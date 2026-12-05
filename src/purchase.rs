//! Sealed purchase review from configured chain/indexer observations. Site
//! captions, images and role labels are never evidence of asset identity.
use crate::builder::{configured_esplora_client, wasm_now_secs, ZincWallet};
use crate::ordinals::client::ResolvedAssets;
use crate::ordinals::shield::{
    analyze_psbt_with_context, AnalysisResult, KnownRareSats, KnownRunes, ShieldContext,
};
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_authority::{review_evidence_is_fresh, ReviewAuthority};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, Psbt, Transaction, Txid};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_GENERIC_PARENT_BYTES: usize = 4 * 1024 * 1024;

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
struct PurchaseContext {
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
    context: PurchaseContext,
    entry: PsbtSigningEntryV1,
    psbt: Psbt,
    foreign: BTreeMap<OutPoint, bitcoin::TxOut>,
    network: bitcoin::Network,
    generic_capture_id: Option<String>,
}
struct UnconfirmedEvidence {
    ancestors: Vec<String>,
    root_scripts: Vec<bitcoin::ScriptBuf>,
}
pub struct ResolvedPurchaseReview {
    limited: bool,
    confirmations: BTreeMap<Txid, crate::review_facts::InputConfirmationStatus>,
    unconfirmed: Option<UnconfirmedEvidence>,
    capture: PurchaseReviewCapture,
    foreign_transactions: BTreeMap<Txid, Transaction>,
    foreign_assets: ResolvedAssets,
    observed_at: u64,
    sources_sha256: String,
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
fn entry_hash(entry: &PsbtSigningEntryV1) -> Result<String, String> {
    let mut entry = entry.clone();
    if let Some(purchase) = &mut entry.purchase {
        purchase.review_id = None;
    }
    let bytes = serde_json::to_vec(&entry).map_err(|_| "purchase.invalid_request")?;
    Ok(sha256::Hash::hash(&bytes).to_string())
}
fn identity(wallet: &ZincWallet) -> String {
    wallet
        .vault_wallet
        .public_descriptor(bdk_wallet::KeychainKind::External)
        .to_string()
}
fn fresh(wallet: &ZincWallet) -> bool {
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
fn context_current(wallet: &ZincWallet, context: &PurchaseContext) -> bool {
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

    fn capture_foreign_review(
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
            network: self.network(),
            generic_capture_id: None,
        })
    }
    fn analyze_authenticated_foreign_review(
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
        let (_, prepared, indices) =
            self.prepare_selected_psbt(&Self::encode_psbt_base64(&psbt), Some(&options), false)?;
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
            &prepared,
            &ShieldContext {
                known_inscriptions: &known,
                known_runes: &runes,
                known_rare_sats: &rare,
                input_scope: None,
                network: self.network(),
                mint_terms: &mint_terms,
                assets_verified: true,
            },
        )
        .map_err(|_| "purchase.analysis_failed")?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        for input in &mut analysis.inputs {
            if !input.is_mine {
                input.confirmation = Some(
                    input
                        .txid
                        .parse::<Txid>()
                        .ok()
                        .and_then(|txid| confirmations.get(&txid).copied())
                        .unwrap_or(crate::review_facts::InputConfirmationStatus::Unknown),
                );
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
        crate::review_facts::apply_encoding_findings(&mut analysis, &capture.entry.psbt)?;
        Ok((prepared, analysis))
    }
    fn apply_unconfirmed_delivery(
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
        if !matches!(self.kind, crate::builder::WalletKind::Seed { .. }) {
            return Err(capture.blocked("unsupported_request", None));
        }
        // This first foreign-ancestry capability cannot dispose of a wallet root,
        // nor use unconfirmed wallet funding (including a clean CPFP exception).
        if evidence
            .root_scripts
            .iter()
            .any(|script| self.owns_output_script(script))
        {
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
            {
                return Err(capture.blocked("unsupported_request", Some(&input.previous_output)));
            }
        }
        if assets.inscriptions.is_empty() || assets.inscriptions.len() > 128 {
            return Err(capture.blocked("asset_identity_unverified", None));
        }
        let carriers: BTreeSet<_> = assets
            .inscriptions
            .iter()
            .map(|asset| asset.satpoint.outpoint)
            .collect();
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
    fn materialize_foreign_parents(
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
fn sources_hash(ord_url: &str, esplora_url: &str) -> String {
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
impl PurchaseReviewCapture {
    fn blocked(&self, code: &'static str, outpoint: Option<&OutPoint>) -> String {
        let index = outpoint.and_then(|point| {
            self.psbt
                .unsigned_tx
                .input
                .iter()
                .position(|input| input.previous_output == *point)
        });
        crate::review_facts::blocked(code, index, false)
    }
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
    async fn resolve_inner(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedPurchaseReview, String> {
        let chain = configured_esplora_client(esplora_url)
            .map_err(|_| self.blocked("backend_unavailable", None))?;
        let (chain_height, ord_height) =
            crate::ancestry::indexed_chain_tip(&chain, ord, self.context.height)
                .await
                .map_err(|error| self.blocked(error.0, None))?;
        if chain_height < self.context.height
            || chain_height > self.context.height.saturating_add(2)
        {
            return Err(self.blocked("review_stale", None));
        }
        // Both explicit and generic reviews use the same network/tip anchors.
        let read_hash = |height| crate::ancestry::block_hash(&chain, height);
        if read_hash(0)
            .await
            .map_err(|error| self.blocked(error.0, None))?
            != bitcoin::blockdata::constants::genesis_block(self.network).block_hash()
            || read_hash(self.context.height)
                .await
                .map_err(|error| self.blocked(error.0, None))?
                != self.context.tip_hash
        {
            return Err(self.blocked("chain_mismatch", None));
        }
        let stable_tip = Some(
            read_hash(chain_height)
                .await
                .map_err(|error| self.blocked(error.0, None))?,
        );
        let supplied = crate::ancestry::SuppliedParents::collect(
            &self.psbt,
            self.entry.parent_evidence.as_ref(),
        )
        .map_err(|error| self.blocked(error.0, None))?;
        let evidence = crate::ancestry::AncestryEvidence::resolve(
            &chain,
            &self.foreign,
            chain_height,
            ord_height,
            &supplied,
        )
        .await;
        let evidence = match evidence {
            Ok(evidence) => evidence,
            Err(error)
                if error.code == "parent_unavailable"
                    && self.entry.purchase.is_none()
                    && self.entry.sale.is_none()
                    && self.entry.parent_evidence.is_none() =>
            {
                let confirmations =
                    crate::ancestry::AncestryEvidence::observe_direct_confirmations(
                        &chain,
                        &self.foreign,
                        chain_height,
                    )
                    .await;
                return Ok(ResolvedPurchaseReview {
                    limited: true,
                    confirmations,
                    unconfirmed: None,
                    capture: self,
                    foreign_transactions: BTreeMap::new(),
                    foreign_assets: ResolvedAssets::default(),
                    observed_at: wasm_now_secs(),
                    sources_sha256: sources_hash(ord.configured_base_url(), esplora_url),
                });
            }
            Err(error) => return Err(self.blocked(error.code, error.origin.as_ref())),
        };
        // An explicit name is only a constraint, never permission to interpret
        // an unconfirmed reveal witness as stable inscription identity.
        if !evidence.unconfirmed.is_empty() {
            for id in self
                .entry
                .purchase
                .iter()
                .flat_map(|declaration| &declaration.inscription_ids)
            {
                let reveal = id
                    .split_once('i')
                    .and_then(|(id, _)| id.parse::<Txid>().ok())
                    .ok_or_else(|| self.blocked("asset_identity_unverified", None))?;
                evidence
                    .verify_named_reveal(&chain, reveal, chain_height, ord_height)
                    .await
                    .map_err(|error| self.blocked(error.0, None))?;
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
            .resolve_assets_for_owned_utxos(&utxos, &scripts, self.network)
            .await
            .map_err(|_| self.blocked("asset_identity_unverified", None))?;
        // A mint can involve only wallet-owned inputs, so it has no foreign
        // holdings from which to discover the rune. Fetch its immutable terms
        // explicitly within this review's existing time/source/state bounds.
        // A failed or mismatched response never becomes a quantity claim.
        if let Some(id) =
            ordinals::Runestone::decipher(&self.psbt.unsigned_tx).and_then(|a| a.mint())
        {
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
            // The first capability proves already-indexed inscriptions only.
            // Rune transformations and rare-sat ancestry need separate claims.
            if !assets.outpoint_runes.is_empty() || !assets.rare_sat_outpoints.is_empty() {
                return Err(self.blocked("unsupported_request", None));
            }
            if assets.inscriptions.len() > 128 {
                return Err(self.blocked("parent_resource_limit", None));
            }
            let mut carried = Vec::new();
            let mut reveals = BTreeSet::new();
            for mut inscription in std::mem::take(&mut assets.inscriptions) {
                if let Some((outpoint, offset)) = evidence
                    .trace(
                        inscription.satpoint.outpoint,
                        inscription.satpoint.offset,
                        &self.foreign,
                    )
                    .map_err(|error| self.blocked(error.0, None))?
                {
                    let reveal = inscription
                        .id
                        .split_once('i')
                        .and_then(|(id, _)| id.parse::<Txid>().ok())
                        .ok_or_else(|| self.blocked("asset_identity_unverified", None))?;
                    if reveals.insert(reveal) {
                        evidence
                            .verify_named_reveal(&chain, reveal, chain_height, ord_height)
                            .await
                            .map_err(|error| self.blocked(error.0, None))?;
                    }
                    inscription.satpoint.outpoint = outpoint;
                    inscription.satpoint.offset = offset;
                    inscription.value = Some(self.foreign[&outpoint].value.to_sat());
                    carried.push(inscription);
                } else {
                    // Counterparty disposal permission covers unknown assets,
                    // not silently dropping an indexed asset from this narrow
                    // proof. Broader known-asset outcomes need separate policy.
                    return Err(self.blocked("unsupported_request", None));
                }
            }
            if carried.is_empty() {
                return Err(self.blocked("asset_identity_unverified", None));
            }
            assets.inscriptions = carried;
            assets.protected_outpoints = assets
                .inscriptions
                .iter()
                .map(|i| i.satpoint.outpoint)
                .collect();
            Some(UnconfirmedEvidence {
                ancestors: evidence
                    .unconfirmed
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                root_scripts: evidence
                    .roots
                    .values()
                    .map(|out| out.script_pubkey.clone())
                    .collect(),
            })
        };
        let confirmations = self
            .foreign
            .keys()
            .map(|op| (op.txid, evidence.confirmation(&op.txid)))
            .collect();
        let transactions = evidence.transactions;
        if let Some(tip) = stable_tip {
            if crate::ancestry::height(&chain)
                .await
                .map_err(|error| self.blocked(error.0, None))?
                != chain_height
                || crate::ancestry::block_hash(&chain, chain_height)
                    .await
                    .map_err(|error| self.blocked(error.0, None))?
                    != tip
            {
                return Err(self.blocked("review_stale", None));
            }
        }
        Ok(ResolvedPurchaseReview {
            limited: false,
            confirmations,
            unconfirmed,
            capture: self,
            foreign_transactions: transactions,
            foreign_assets: assets,
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash(ord.configured_base_url(), esplora_url),
        })
    }
}

/// Authenticated transaction facts for an ordinary site PSBT. No site caption
/// or guessed marketplace role is promoted into action semantics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenericPsbtReviewV1 {
    pub version: u8,
    pub evidence_status: String,
    pub review_id: String,
    pub request_sha256: String,
    pub unsigned_txid: String,
    /// Descriptor-confirmed ownership, including external receive addresses.
    pub owned_output_indices: Vec<usize>,
    pub analysis: AnalysisResult,
}
pub(crate) struct VerifiedGenericReview {
    context: PurchaseContext,
    entry_psbt: String,
    request_hash: String,
    foreign_transactions: BTreeMap<Txid, Transaction>,
    observed_at: u64,
    sources_sha256: String,
    review: GenericPsbtReviewV1,
}
impl ZincWallet {
    fn generic_entry_requires_backend_review(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<bool, String> {
        let mut psbt = Psbt::deserialize(
            &STANDARD
                .decode(&entry.psbt)
                .map_err(|_| "generic.invalid_request")?,
        )
        .map_err(|_| "generic.invalid_request")?;
        self.enrich_and_validate_prevouts(&mut psbt)?;
        for index in 0..psbt.inputs.len() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "generic.missing_prevout")?;
            if !self.owns_output_script(&prevout.script_pubkey) {
                return Ok(true);
            }
        }
        if entry.parent_evidence.is_some() {
            return Err("parent.unused_evidence".into());
        }
        // Mint terms are backend facts even when every input is ours.
        Ok(ordinals::Runestone::decipher(&psbt.unsigned_tx)
            .and_then(|a| a.mint())
            .is_some())
    }
    pub fn capture_generic_psbt_review(
        &mut self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<PurchaseReviewCapture, String> {
        self.capture_generic_psbt_review_for_signer(entry, false)
    }
    pub fn capture_external_generic_psbt_review(
        &mut self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<PurchaseReviewCapture, String> {
        self.capture_generic_psbt_review_for_signer(entry, true)
    }
    fn capture_generic_psbt_review_for_signer(
        &mut self,
        entry: &PsbtSigningEntryV1,
        external: bool,
    ) -> Result<PurchaseReviewCapture, String> {
        PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry.clone()],
        }
        .validate()?;
        if entry.purchase.is_some() || entry.sale.is_some() {
            return Err("generic.invalid_request".into());
        }
        ReviewAuthority::capture(self, external)?;
        if !self.generic_entry_requires_backend_review(entry)? {
            return Err("generic.not_required".into());
        }
        let mut capture = self
            .capture_foreign_review(entry, external, false)
            .map_err(generic_error)?;
        let hash = entry_hash(entry)?;
        let now = wasm_now_secs();
        let live: BTreeSet<_> = self
            .generic_reviews
            .iter()
            .filter(|(_, proof)| {
                context_current(self, &proof.context)
                    && review_evidence_is_fresh(proof.observed_at, now)
            })
            .map(|(id, _)| id.clone())
            .collect();
        self.generic_reviews
            .retain(|id, proof| proof.request_hash != hash && live.contains(id));
        self.generic_review_captures
            .retain(|_, (_, at)| review_evidence_is_fresh(*at, now));
        if !self.generic_review_captures.contains_key(&hash)
            && self.generic_review_captures.len() >= 16
        {
            return Err("generic.review_capacity".into());
        }
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let capture_id = hex::encode(nonce);
        capture.generic_capture_id = Some(capture_id.clone());
        self.generic_review_captures.insert(hash, (capture_id, now));

        Ok(capture)
    }
    pub fn apply_generic_psbt_review(
        &mut self,
        resolved: ResolvedPurchaseReview,
    ) -> Result<GenericPsbtReviewV1, String> {
        self.apply_generic_psbt_review_with_accounts(resolved, &[])
    }
    /// Account indices come only from the privileged host's installed roster.
    /// This diagnostic never authorizes a plan or modifies signing eligibility.
    pub fn apply_generic_psbt_review_with_accounts(
        &mut self,
        resolved: ResolvedPurchaseReview,
        known_account_indices: &[u32],
    ) -> Result<GenericPsbtReviewV1, String> {
        crate::review_facts::validate_review_account_indices(known_account_indices)?;
        let capture = &resolved.capture;
        if capture.entry.purchase.is_some() || capture.entry.sale.is_some() {
            return Err("generic.invalid_request".into());
        }
        if !context_current(self, &capture.context)
            || !review_evidence_is_fresh(resolved.observed_at, wasm_now_secs())
        {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        let capture_hash = entry_hash(&capture.entry)?;
        if capture.generic_capture_id.as_ref().is_none_or(|id| {
            self.generic_review_captures
                .get(&capture_hash)
                .is_none_or(|(current, _)| current != id)
        }) {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        // Consume the lookup ticket before fallible analysis. An older async
        // result cannot replace a newer review of the same original request.
        self.generic_review_captures.remove(&capture_hash);
        if resolved.limited {
            return self.apply_wallet_bounded_review(resolved, known_account_indices);
        }
        resolved
            .foreign_transactions
            .values()
            .try_fold(0usize, |total, parent| {
                total
                    .checked_add(parent.total_size())
                    .filter(|bytes| *bytes <= MAX_GENERIC_PARENT_BYTES)
            })
            .ok_or("generic.parent_resource_limit")?;
        for (outpoint, expected) in &capture.foreign {
            let parent = resolved
                .foreign_transactions
                .get(&outpoint.txid)
                .filter(|parent| parent.compute_txid() == outpoint.txid)
                .ok_or("generic.prevout_unverified")?;
            if parent.output.get(outpoint.vout as usize) != Some(expected) {
                return Err("generic.prevout_unverified".into());
            }
        }
        if resolved.foreign_assets.inscriptions.iter().any(|asset| {
            capture
                .foreign
                .get(&asset.satpoint.outpoint)
                .is_none_or(|out| asset.satpoint.offset >= out.value.to_sat())
        }) {
            return Err("generic.asset_identity_unverified".into());
        }
        if let Some((account, input)) =
            self.generic_review_account_mismatch(capture, known_account_indices)?
        {
            return Err(crate::review_facts::review_account_mismatch(account, input));
        }
        let (prepared, mut analysis) = self
            .analyze_authenticated_foreign_review(
                capture,
                &resolved.foreign_transactions,
                &resolved.foreign_assets,
                &resolved.confirmations,
            )
            .map_err(generic_error)?;
        self.apply_unconfirmed_delivery(
            capture,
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
                .is_some_and(|a| a.is_cenotaph || !a.burned.is_empty())
        {
            return Err("generic.asset_preservation_failed".into());
        }
        // A foreign inscription is not permission to split its postage among
        // other recipients or fees. Preserve its entire source interval in its
        // actual destination output; the destination need not be ours.
        let mut start = 0u64;
        for (index, input) in prepared.unsigned_tx.input.iter().enumerate() {
            let value = prepared
                .spend_utxo(index)
                .map_err(|_| "generic.missing_prevout")?
                .value
                .to_sat();
            let end = start.checked_add(value).ok_or("generic.money_overflow")?;
            for asset in resolved
                .foreign_assets
                .inscriptions
                .iter()
                .filter(|asset| asset.satpoint.outpoint == input.previous_output)
            {
                let destination = analysis
                    .inscription_destinations
                    .get(&asset.id)
                    .and_then(|dest| dest.vout)
                    .ok_or("generic.asset_preservation_failed")?
                    as usize;
                let output_start = prepared
                    .unsigned_tx
                    .output
                    .iter()
                    .take(destination)
                    .try_fold(0u64, |total, output| {
                        total.checked_add(output.value.to_sat())
                    })
                    .ok_or("generic.money_overflow")?;
                let output_end = output_start
                    .checked_add(prepared.unsigned_tx.output[destination].value.to_sat())
                    .ok_or("generic.money_overflow")?;
                if start < output_start || end > output_end {
                    return Err("generic.postage_not_preserved".into());
                }
            }
            start = end;
        }
        self.store_generic_review(resolved, analysis)
    }
    fn store_generic_review(
        &mut self,
        resolved: ResolvedPurchaseReview,
        analysis: AnalysisResult,
    ) -> Result<GenericPsbtReviewV1, String> {
        let capture = &resolved.capture;
        let prepared = &capture.psbt;
        let hash = entry_hash(&capture.entry)?;
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let review_id = hex::encode(nonce);
        let review = GenericPsbtReviewV1 {
            version: 1,
            evidence_status: if resolved.limited {
                "wallet-bounded"
            } else {
                "verified"
            }
            .into(),
            review_id: review_id.clone(),
            request_sha256: hash.clone(),
            unsigned_txid: prepared.unsigned_tx.compute_txid().to_string(),
            owned_output_indices: prepared
                .unsigned_tx
                .output
                .iter()
                .enumerate()
                .filter_map(|(index, output)| {
                    self.owns_output_script(&output.script_pubkey)
                        .then_some(index)
                })
                .collect(),
            analysis,
        };
        self.generic_reviews
            .retain(|_, proof| review_evidence_is_fresh(proof.observed_at, wasm_now_secs()));
        if self.generic_reviews.len() >= 16 {
            return Err("generic.review_capacity".into());
        }
        self.generic_reviews.insert(
            review_id,
            VerifiedGenericReview {
                context: resolved.capture.context,
                entry_psbt: resolved.capture.entry.psbt,
                request_hash: hash,
                foreign_transactions: resolved.foreign_transactions,
                observed_at: resolved.observed_at,
                sources_sha256: resolved.sources_sha256,
                review: review.clone(),
            },
        );
        Ok(review)
    }

    fn apply_wallet_bounded_review(
        &mut self,
        resolved: ResolvedPurchaseReview,
        accounts: &[u32],
    ) -> Result<GenericPsbtReviewV1, String> {
        let capture = &resolved.capture;
        if capture.entry.purchase.is_some()
            || capture.entry.sale.is_some()
            || capture.entry.parent_evidence.is_some()
            || resolved.unconfirmed.is_some()
            || !resolved.foreign_transactions.is_empty()
        {
            return Err(capture.blocked("unsupported_request", None));
        }
        if let Some((account, input)) = self.generic_review_account_mismatch(capture, accounts)? {
            return Err(crate::review_facts::review_account_mismatch(account, input));
        }
        let options = capture.entry.effective_options()?;
        let mut psbt = capture.psbt.clone();
        // Respect the same explicit mode override as the selected signer.
        let indices = self.selected_signing_inputs(&psbt, Some(&options))?;
        for &index in &indices {
            if let Some(mode) = options.sighash {
                let requested = bitcoin::psbt::PsbtSighashType::from_u32(mode.into());
                if psbt.inputs[index]
                    .sighash_type
                    .is_some_and(|old| old != requested)
                {
                    return Err(capture.blocked("unsupported_request", None));
                }
                psbt.inputs[index].sighash_type = Some(requested);
            }
        }
        let bound = self.derive_wallet_bound(&psbt, &indices)?;
        let mut analysis = self.analyze_psbt_with_wallet_context(&psbt)?;
        if analysis.warning_level == crate::ordinals::shield::WarningLevel::Danger {
            return Err(capture.blocked("unsupported_request", None));
        }
        // Unsupplied bodies prove no foreign assets, sat paths or total fee.
        // No caller caption can restore these deliberately suppressed claims.
        analysis.wallet_bound = Some(bound);
        analysis.assets_verified = false;
        analysis.sat_flow_reliable = false;
        analysis.warning_level = crate::ordinals::shield::WarningLevel::Warn;
        analysis.fee_sats = 0;
        analysis.fee_rate_sat_vb = None;
        analysis.new_inscriptions.clear();
        analysis.inscriptions_burned.clear();
        analysis.inscription_destinations.clear();
        analysis.rare_sats_burned.clear();
        analysis.rune_actions = None;
        analysis.warnings.clear();
        analysis.findings = vec![crate::review_facts::ReviewFindingV1::new(
            crate::review_facts::FindingCode::ForeignInputsUnverified,
            crate::ordinals::shield::WarningLevel::Warn,
            None,
        )];
        for input in &mut analysis.inputs {
            input.inscriptions.clear();
            input.runes.clear();
            input.rare_sats.clear();
            if !input.is_mine {
                input.confirmation = Some(
                    input
                        .txid
                        .parse::<Txid>()
                        .ok()
                        .and_then(|txid| resolved.confirmations.get(&txid).copied())
                        .unwrap_or(crate::review_facts::InputConfirmationStatus::Unknown),
                );
            }
        }
        for output in &mut analysis.outputs {
            output.inscriptions.clear();
            output.runes.clear();
            output.rare_sats.clear();
        }
        crate::review_facts::apply_encoding_findings(&mut analysis, &capture.entry.psbt)?;
        self.store_generic_review(resolved, analysis)
    }
    pub(crate) fn authorize_wallet_bounded_review(
        &self,
        psbt: &Psbt,
        scope: Option<&[usize]>,
    ) -> Result<bool, String> {
        let Some(proof) = self.generic_reviews.values().find(|proof| {
            proof.review.analysis.wallet_bound.is_some()
                && proof.review.unsigned_txid == psbt.unsigned_tx.compute_txid().to_string()
        }) else {
            return Ok(false);
        };
        if !context_current(self, &proof.context)
            || !review_evidence_is_fresh(proof.observed_at, wasm_now_secs())
        {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        let original = Psbt::deserialize(
            &STANDARD
                .decode(&proof.entry_psbt)
                .map_err(|_| "generic.invalid_request")?,
        )
        .map_err(|_| "generic.invalid_request")?;
        if original.unsigned_tx != psbt.unsigned_tx {
            return Err("generic.review_mismatch".into());
        }
        // Unverified fields can affect digest construction, but never the debit
        // bound. Their exact saved value/script must nevertheless stay unchanged.
        for &index in &proof
            .review
            .analysis
            .wallet_bound
            .as_ref()
            .unwrap()
            .unverified_input_indices
        {
            if original.inputs.get(index) != psbt.inputs.get(index) {
                return Err("generic.review_mismatch".into());
            }
        }
        let scope = scope.ok_or("generic.review_scope_required")?;
        let actual = self.derive_wallet_bound(psbt, scope)?;
        if Some(&actual) != proof.review.analysis.wallet_bound.as_ref() {
            return Err("generic.review_mismatch".into());
        }
        Ok(true)
    }

    fn generic_review_account_mismatch(
        &self,
        capture: &PurchaseReviewCapture,
        known_account_indices: &[u32],
    ) -> Result<Option<(u32, usize)>, String> {
        // An implicit selection means active-wallet inputs only. Never infer
        // requested scope from a seller, caption, or address constraint.
        let Some(indices) = capture.entry.effective_options()?.sign_inputs else {
            return Ok(None);
        };
        if indices.is_empty() || !matches!(self.kind, crate::WalletKind::Seed { .. }) {
            return Ok(None);
        }
        let mut selected = Vec::with_capacity(indices.len());
        for index in indices {
            let Some(input) = capture.psbt.inputs.get(index) else {
                return Ok(None);
            };
            let Ok(prevout) = capture.psbt.spend_utxo(index) else {
                return Ok(None);
            };
            if input.final_script_sig.is_some()
                || input.final_script_witness.is_some()
                || self.owns_output_script(&prevout.script_pubkey)
            {
                return Ok(None);
            }
            selected.push((index, prevout.script_pubkey.clone()));
        }
        let mut targets = Vec::new();
        for &index in known_account_indices {
            if index == self.active_account_index() {
                continue;
            }
            // The existing discovery ceiling bounds this diagnostic too. No
            // account is discovered, installed, selected, or returned here.
            let account = self.get_account_range(index, 1)?.remove(0);
            let scripts: Vec<_> = std::iter::once(account.taproot_address)
                .chain(account.payment_address)
                .filter_map(|address| {
                    address
                        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                        .ok()
                })
                .filter_map(|address| address.require_network(self.network()).ok())
                .map(|address| address.script_pubkey())
                .collect();
            if selected.iter().all(|(_, script)| scripts.contains(script)) {
                targets.push(index);
            }
        }
        Ok(if targets.len() == 1 {
            Some((targets[0], selected[0].0))
        } else {
            None
        })
    }
    pub(crate) fn review_analysis_for_entry(
        &self,
        entry: &PsbtSigningEntryV1,
        psbt: &Psbt,
    ) -> Result<AnalysisResult, String> {
        if entry.purchase.is_some() {
            return Ok(self.purchase_review(entry)?.analysis);
        }
        if self.generic_entry_requires_backend_review(entry)? {
            return Ok(self.require_generic_review(entry)?.review.analysis.clone());
        }
        let mut analysis = self.analyze_psbt_with_wallet_context(psbt)?;
        crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
        Ok(analysis)
    }
    fn require_generic_review(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<&VerifiedGenericReview, String> {
        let hash = entry_hash(entry)?;
        let proof = self
            .generic_reviews
            .values()
            .find(|proof| proof.request_hash == hash)
            .ok_or("generic.review_required")?;
        if !context_current(self, &proof.context)
            || !review_evidence_is_fresh(proof.observed_at, wasm_now_secs())
        {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        Ok(proof)
    }
    pub(crate) fn require_generic_review_if_foreign(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<(), String> {
        if entry.purchase.is_none()
            && entry.sale.is_none()
            && self.generic_entry_requires_backend_review(entry)?
        {
            self.require_generic_review(entry)?;
        }
        Ok(())
    }
    pub(crate) fn external_generic_psbt(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<String, String> {
        if !self.generic_entry_requires_backend_review(entry)? {
            return Ok(entry.psbt.clone());
        }
        let proof = self.require_generic_review(entry)?;
        self.materialize_foreign_parents(entry, &proof.foreign_transactions)
            .map_err(generic_error)
    }
    pub fn generic_psbt_review_for_sources(
        &self,
        entry: &PsbtSigningEntryV1,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<GenericPsbtReviewV1, String> {
        if !self.generic_entry_requires_backend_review(entry)? {
            return Err("generic.not_required".into());
        }
        let proof = self.require_generic_review(entry)?;
        if proof.sources_sha256 != sources_hash(ord_url, esplora_url) {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        Ok(proof.review.clone())
    }
    pub(crate) fn generic_review_plan_bindings(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<Vec<Option<String>>, String> {
        request
            .entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                if self.signature_authorization_plan(request, index)?.is_some()
                    || self.in_batch_reveal(request, index)?
                {
                    return Ok(None);
                }
                if entry.purchase.is_none()
                    && entry.sale.is_none()
                    && self.generic_entry_requires_backend_review(entry)?
                {
                    Ok(Some(
                        self.require_generic_review(entry)?.review.review_id.clone(),
                    ))
                } else {
                    Ok(None)
                }
            })
            .collect()
    }
    pub(crate) fn authenticated_generic_prevouts(
        &self,
        psbt: &Psbt,
    ) -> BTreeMap<Txid, Transaction> {
        let encoded = Self::encode_psbt_base64(psbt);
        self.generic_reviews
            .values()
            .filter(|proof| {
                proof.entry_psbt == encoded
                    && context_current(self, &proof.context)
                    && review_evidence_is_fresh(proof.observed_at, wasm_now_secs())
            })
            .flat_map(|proof| {
                proof
                    .foreign_transactions
                    .iter()
                    .map(|(id, tx)| (*id, tx.clone()))
            })
            .collect()
    }
}
fn generic_error(error: String) -> String {
    error.replacen("purchase.", "generic.", 1)
}

// Unit fixtures already carry their public synthetic parent transactions. This
// helper exercises capture/apply; async resolver authentication is tested below.
#[cfg(test)]
pub(crate) fn prepare_generic_fixture_reviews(
    wallet: &mut ZincWallet,
    entries: &[PsbtSigningEntryV1],
) -> Result<(), String> {
    for entry in entries {
        let capture = if matches!(wallet.kind, crate::WalletKind::Hardware { .. }) {
            wallet.capture_external_generic_psbt_review(entry)
        } else {
            wallet.capture_generic_psbt_review(entry)
        };
        let capture = match capture {
            Ok(capture) => capture,
            Err(error) if error == "generic.not_required" => continue,
            Err(error) => return Err(error),
        };
        let foreign_transactions = capture
            .psbt
            .inputs
            .iter()
            .filter_map(|input| input.non_witness_utxo.clone())
            .map(|parent| (parent.compute_txid(), parent))
            .collect();
        wallet.apply_generic_psbt_review(ResolvedPurchaseReview {
            limited: false,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            capture,
            foreign_transactions,
            foreign_assets: ResolvedAssets::default(),
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::AddressScheme;
    use crate::ordinals::types::{Inscription, Satpoint};
    use crate::tests::scoped_signing::{
        batch_entry, decode, encode, ready_utxos, setup, setup_versioned, verify_selected,
    };
    use bitcoin::{Amount, TxOut};

    fn limited_fixture(
        scheme: AddressScheme,
        payment: crate::builder::PaymentAddressType,
    ) -> (ZincWallet, PsbtSigningEntryV1) {
        let (mut wallet, mut psbt, _) =
            setup_versioned(scheme, payment, bitcoin::transaction::Version::TWO, 1000);
        ready_utxos(&mut wallet);
        psbt = decode(&wallet.enrich_psbt_key_origins(&encode(&psbt)).unwrap());
        psbt.inputs[0].non_witness_utxo = None;
        psbt.inputs[0].tap_key_sig = None;
        let own_script = psbt.unsigned_tx.output[0].script_pubkey.clone();
        let foreign_script = psbt.spend_utxo(0).unwrap().script_pubkey.clone();
        psbt.unsigned_tx.output = vec![
            TxOut {
                value: Amount::from_sat(10000),
                script_pubkey: own_script,
            },
            TxOut {
                value: Amount::from_sat(49000),
                script_pubkey: foreign_script,
            },
        ];
        psbt.outputs = vec![Default::default(); 2];
        let mut entry = batch_entry("limited", &psbt, 1, false);
        entry.options.sign_inputs = Some(vec![1, 2]);
        (wallet, entry)
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn limited_review_retains_direct_confirmation_observations_and_reported_fee() {
        for status in [
            crate::review_facts::InputConfirmationStatus::Confirmed,
            crate::review_facts::InputConfirmationStatus::Unconfirmed,
            crate::review_facts::InputConfirmationStatus::Unknown,
        ] {
            let (mut wallet, entry) = limited_fixture(
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NestedSegwit,
            );
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let txid = capture.psbt.unsigned_tx.input[0].previous_output.txid;
            let mut resolved = limited_resolved(capture);
            resolved.confirmations.insert(txid, status);
            let review = wallet.apply_generic_psbt_review(resolved).unwrap();
            assert_eq!(review.analysis.inputs[0].confirmation, Some(status));
            assert!(review
                .analysis
                .inputs
                .iter()
                .filter(|input| input.is_mine)
                .all(|input| input.confirmation
                    == Some(crate::review_facts::InputConfirmationStatus::Confirmed)));
            assert_eq!(
                review
                    .analysis
                    .wallet_bound
                    .as_ref()
                    .unwrap()
                    .reported_fee_sats,
                Some(1000)
            );
            assert_eq!(review.analysis.fee_sats, 0);
            assert!(!review.analysis.assets_verified);
            assert!(!review.analysis.sat_flow_reliable);
            assert_eq!(
                review.analysis.warning_level,
                crate::ordinals::shield::WarningLevel::Warn
            );
        }
    }
    fn limited_resolved(capture: PurchaseReviewCapture) -> ResolvedPurchaseReview {
        ResolvedPurchaseReview {
            limited: true,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            capture,
            foreign_transactions: BTreeMap::new(),
            foreign_assets: ResolvedAssets::default(),
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn withheld_parents_produce_bound_review_and_exact_selected_plan_without_asset_claims() {
        for (scheme, payment) in [
            (
                AddressScheme::Unified,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NestedSegwit,
            ),
        ] {
            let (mut wallet, entry) = limited_fixture(scheme, payment);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let review = wallet
                .apply_generic_psbt_review(limited_resolved(capture))
                .unwrap();
            assert_eq!(review.evidence_status, "wallet-bounded");
            assert!(!review.analysis.assets_verified);
            assert!(!review.analysis.sat_flow_reliable);
            assert_eq!(review.analysis.fee_sats, 0);
            assert!(review.analysis.fee_rate_sat_vb.is_none());
            assert!(review.analysis.inscription_destinations.is_empty());
            assert!(review
                .analysis
                .inputs
                .iter()
                .all(|i| i.inscriptions.is_empty()));
            assert_eq!(
                review.analysis.inputs[0].confirmation,
                Some(crate::review_facts::InputConfirmationStatus::Unknown)
            );
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry.clone()],
            };
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(plan.entries[0].operations.len(), 2);
            assert_eq!(
                plan.entries[0].review_facts.wallet_bound,
                review.analysis.wallet_bound
            );
            assert_eq!(
                plan.entries[0].review_facts.level,
                crate::ordinals::shield::WarningLevel::Warn
            );
            plan.validate().unwrap();
            assert!(wallet
                .generic_psbt_review_for_sources(&entry, "https://other.test", "https://chain.test")
                .is_err());
            let mut changed = request.clone();
            changed.entries[0].caption = Some("Changed request".into());
            assert!(wallet.preflight_psbt_batch_plan(&changed).is_err());
            let refreshed = wallet.capture_generic_psbt_review(&entry).unwrap();
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            wallet
                .apply_generic_psbt_review(limited_resolved(refreshed))
                .unwrap();
            let mut changed = decode(&entry.psbt);
            changed.unsigned_tx.output[0].value = Amount::from_sat(58000);
            assert!(!wallet
                .authorize_wallet_bounded_review(&changed, Some(&[1, 2]))
                .unwrap());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn wallet_bound_final_software_boundary_keeps_foreign_records_and_rechecks_protection() {
        for (scheme, payment) in [
            (
                AddressScheme::Unified,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NestedSegwit,
            ),
        ] {
            // Only the existing deterministic regtest fixtures, never a live wallet.
            let (mut wallet, entry) = limited_fixture(scheme, payment);
            let original = decode(&entry.psbt);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            wallet
                .apply_generic_psbt_review(limited_resolved(capture))
                .unwrap();
            let mut batch = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry.clone()],
            };
            batch.review = Some(
                wallet
                    .preflight_psbt_batch_plan(&batch)
                    .unwrap()
                    .review_binding(),
            );
            let result = wallet.sign_psbt_batch(&batch).unwrap();
            let signed = decode(&result[0].psbt);
            assert_eq!(signed.inputs[0], original.inputs[0]);
            verify_selected(&signed, 1);
            verify_selected(&signed, 2);
            let mut altered = original.clone();
            altered.inputs[0].unknown.clear();
            assert!(wallet
                .authorize_wallet_bounded_review(&altered, Some(&[1, 2]))
                .is_err());
            // Even without a generation change, loss of classification revokes
            // authority. Unknown received outputs cannot become spending inputs.
            wallet
                .classified_outpoints
                .remove(&original.unsigned_tx.input[1].previous_output);
            assert!(wallet
                .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                    review: None,
                    ..batch
                })
                .is_err());
        }
    }

    #[test]
    #[ignore = "Explicit public synthetic review export; fresh output path required"]
    fn export_wallet_bounded_review_vectors() {
        let output = std::env::var("ZINC_WALLET_BOUND_VECTORS").expect("fresh output path");
        let mut rows = Vec::new();
        for (scheme, payment) in [
            (
                AddressScheme::Unified,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NativeSegwit,
            ),
            (
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NestedSegwit,
            ),
        ] {
            let (mut wallet, entry) = limited_fixture(scheme, payment);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let review = wallet
                .apply_generic_psbt_review(limited_resolved(capture))
                .unwrap();
            let mut analysis = serde_json::to_value(&review.analysis).unwrap();
            let mut facts = serde_json::to_value(&review).unwrap();
            facts.as_object_mut().unwrap().remove("analysis");
            analysis["foreign_facts"] = facts;
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            request.review = Some(plan.review_binding());
            rows.push(serde_json::json!({"request":request,"plan":plan,"analyses":[analysis]}));
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)
            .unwrap();
        file.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
            .unwrap();
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn withheld_parent_authority_refuses_mutated_amounts_scope_stale_state_and_declared_purchases()
    {
        let (mut wallet, entry) = limited_fixture(
            AddressScheme::Dual,
            crate::builder::PaymentAddressType::NativeSegwit,
        );
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        wallet
            .apply_generic_psbt_review(limited_resolved(capture))
            .unwrap();
        let mut changed = decode(&entry.psbt);
        changed.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(19999);
        assert!(wallet
            .authorize_wallet_bounded_review(&changed, Some(&[1, 2]))
            .is_err());
        let original = decode(&entry.psbt);
        assert!(wallet
            .authorize_wallet_bounded_review(&original, Some(&[1]))
            .is_err());
        wallet.chain_observed_at_unix = Some(0);
        assert!(wallet
            .authorize_wallet_bounded_review(&original, Some(&[1, 2]))
            .is_err());
        let (mut wallet, mut entry) = limited_fixture(
            AddressScheme::Dual,
            crate::builder::PaymentAddressType::NativeSegwit,
        );
        entry.purchase = Some(PurchaseDeclarationV1 {
            inscription_ids: vec![format!("{}i0", "11".repeat(32))],
            review_id: None,
        });
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        assert!(wallet
            .apply_wallet_bounded_review(limited_resolved(capture), &[])
            .is_err());
    }

    #[test]
    fn bounded_review_remains_authorized_after_two_minutes_but_not_five() {
        for age in [121, 299, 301] {
            let (mut wallet, entry) = limited_fixture(
                AddressScheme::Dual,
                crate::builder::PaymentAddressType::NativeSegwit,
            );
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            wallet
                .apply_generic_psbt_review(limited_resolved(capture))
                .unwrap();
            let observed = wasm_now_secs() - age;
            wallet.chain_observed_at_unix = Some(observed);
            wallet.ordinals_observed_at_unix = Some(observed);
            let proof = wallet.generic_reviews.values_mut().next().unwrap();
            proof.observed_at = observed;
            proof.context.observed_chain = Some(observed);
            proof.context.observed_assets = Some(observed);
            assert_eq!(wallet.require_generic_review(&entry).is_ok(), age < 300);
            let original = decode(&entry.psbt);
            let authorization = wallet.authorize_wallet_bounded_review(&original, Some(&[1, 2]));
            assert_eq!(
                authorization.is_ok(),
                age < 300,
                "age {age}: {authorization:?}"
            );
        }
    }

    fn fixture(scheme: AddressScheme, count: u32) -> (ZincWallet, PsbtSigningEntryV1, Transaction) {
        let (mut wallet, mut psbt, foreign) = setup(scheme);
        ready_utxos(&mut wallet);
        let receive = wallet.peek_taproot_address(0).script_pubkey();
        psbt.unsigned_tx.output = vec![
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: receive,
            },
            TxOut {
                value: Amount::from_sat(19_000),
                script_pubkey: foreign.output[0].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: psbt.unsigned_tx.output[0].script_pubkey.clone(),
            },
        ];
        psbt.outputs = vec![Default::default(); 3];
        // Re-sign the foreign SINGLE|ACP against this exact purchase output.
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
        );
        use bitcoin::key::TapTweak;
        let hash = bitcoin::sighash::SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(
                0,
                &bitcoin::sighash::Prevouts::One(0, &foreign.output[0]),
                bitcoin::TapSighashType::SinglePlusAnyoneCanPay,
            )
            .unwrap();
        psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
            signature: secp.sign_schnorr_no_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                &key.tap_tweak(&secp, None).to_keypair(),
            ),
            sighash_type: bitcoin::TapSighashType::SinglePlusAnyoneCanPay,
        });
        // A SegWit buyer can obtain foreign amount proofs from the sealed read.
        psbt.inputs[0].non_witness_utxo = None;
        let mut entry = batch_entry("purchase", &psbt, 1, false);
        entry.purchase = Some(PurchaseDeclarationV1 {
            inscription_ids: (0..count)
                .map(|i| format!("{}i{i}", "ab".repeat(32)))
                .collect(),
            review_id: None,
        });
        (wallet, entry, foreign)
    }
    fn resolved(
        capture: PurchaseReviewCapture,
        foreign: Transaction,
        same_sat: bool,
    ) -> ResolvedPurchaseReview {
        let mut assets = ResolvedAssets::default();
        let outpoint = OutPoint::new(foreign.compute_txid(), 0);
        for (index, id) in capture
            .entry
            .purchase
            .as_ref()
            .unwrap()
            .inscription_ids
            .iter()
            .enumerate()
        {
            assets.inscriptions.push(Inscription {
                id: id.clone(),
                number: i64::try_from(index).unwrap(),
                satpoint: Satpoint {
                    outpoint,
                    offset: if same_sat { 0 } else { index as u64 },
                },
                content_type: Some("image/png".into()),
                value: Some(20_000),
                content_length: None,
                timestamp: None,
            });
        }
        assets.protected_outpoints.insert(outpoint);
        ResolvedPurchaseReview {
            limited: false,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            capture,
            foreign_transactions: [(foreign.compute_txid(), foreign)].into_iter().collect(),
            foreign_assets: assets,
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
        }
    }

    fn generic_fixture(scheme: AddressScheme) -> (ZincWallet, PsbtSigningEntryV1, Transaction) {
        let (wallet, mut entry, foreign) = fixture(scheme, 1);
        entry.purchase = None;
        (wallet, entry, foreign)
    }
    fn generic_resolved(
        capture: PurchaseReviewCapture,
        foreign: Transaction,
        inscription: bool,
    ) -> ResolvedPurchaseReview {
        let mut assets = ResolvedAssets::default();
        if inscription {
            let outpoint = OutPoint::new(foreign.compute_txid(), 0);
            assets.inscriptions.push(Inscription {
                id: format!("{}i0", "ab".repeat(32)),
                number: 0,
                satpoint: Satpoint {
                    outpoint,
                    offset: 0,
                },
                content_type: Some("image/png".into()),
                value: Some(20_000),
                content_length: None,
                timestamp: None,
            });
            assets.protected_outpoints.insert(outpoint);
        }
        ResolvedPurchaseReview {
            limited: false,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            capture,
            foreign_transactions: [(foreign.compute_txid(), foreign)].into_iter().collect(),
            foreign_assets: assets,
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
        }
    }
    fn account_mismatch_fixture() -> (ZincWallet, PsbtSigningEntryV1) {
        account_mismatch_fixture_for(
            AddressScheme::Unified,
            crate::PaymentAddressType::NativeSegwit,
        )
    }
    fn account_mismatch_fixture_for(
        scheme: AddressScheme,
        payment_type: crate::PaymentAddressType,
    ) -> (ZincWallet, PsbtSigningEntryV1) {
        account_mismatch_fixture_for_mode(scheme, payment_type, crate::DerivationMode::Account)
    }
    fn account_mismatch_fixture_for_mode(
        scheme: AddressScheme,
        payment_type: crate::PaymentAddressType,
        derivation_mode: crate::DerivationMode,
    ) -> (ZincWallet, PsbtSigningEntryV1) {
        let (owner, original, _) = setup_versioned(
            scheme,
            payment_type,
            bitcoin::transaction::Version::TWO,
            1_000,
        );
        let crate::WalletKind::Seed { master_xprv } = &owner.kind else {
            unreachable!()
        };
        // Reuse the scoped-signing fixture identity; no new seed/key fixture.
        let mut wallet = crate::WalletBuilder::new(bitcoin::Network::Regtest)
            .kind(crate::WalletKind::Seed {
                master_xprv: *master_xprv,
            })
            .with_scheme(scheme)
            .with_derivation_mode(derivation_mode)
            .with_payment_address_type(payment_type)
            .with_account_index(1)
            .build()
            .unwrap();
        ready_utxos(&mut wallet);
        let mut psbt = original.clone();
        psbt.unsigned_tx.input = vec![original.unsigned_tx.input[1].clone()];
        psbt.inputs = vec![original.inputs[1].clone()];
        psbt.unsigned_tx.output[0].value = Amount::from_sat(19_000);
        // Scoped-signing funds its next receive child; navigation deliberately
        // recognizes only the installed roster's primary receive addresses.
        let expected = if scheme == AddressScheme::Dual {
            owner.peek_payment_address(0).unwrap().script_pubkey()
        } else {
            owner.peek_taproot_address(0).script_pubkey()
        };
        let mut parent = psbt.inputs[0].non_witness_utxo.clone().unwrap();
        parent.output[0].script_pubkey = expected.clone();
        psbt.unsigned_tx.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
        psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
        psbt.inputs[0].non_witness_utxo = Some(parent);
        let account = wallet.get_account_range(0, 1).unwrap().remove(0);
        let address = if scheme == AddressScheme::Dual {
            account.payment_address.unwrap()
        } else {
            account.taproot_address
        };
        assert_eq!(
            expected,
            address
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .unwrap()
                .require_network(bitcoin::Network::Regtest)
                .unwrap()
                .script_pubkey()
        );
        let mut entry = batch_entry("account-navigation", &psbt, 0, false);
        // Deliberately retain the active/granted account address. The hint must
        // come from the actual authenticated prevout, never this constraint.
        entry.operations = Some(vec![crate::psbt_batch::PsbtSigningOperationV1 {
            input_index: 0,
            address: Some(wallet.peek_taproot_address(0).to_string()),
            public_key: None,
            derivation_path: None,
        }]);
        (wallet, entry)
    }
    fn account_mismatch_resolved(capture: PurchaseReviewCapture) -> ResolvedPurchaseReview {
        let foreign_transactions = capture
            .psbt
            .inputs
            .iter()
            .filter_map(|input| input.non_witness_utxo.clone())
            .map(|parent| (parent.compute_txid(), parent))
            .collect();
        ResolvedPurchaseReview {
            limited: false,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            capture,
            foreign_transactions,
            foreign_assets: ResolvedAssets::default(),
            observed_at: wasm_now_secs(),
            sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn account_mismatch_is_authenticated_selected_known_local_navigation_only() {
        use crate::review_facts::parse_review_account_mismatch_error as parse;
        for (scheme, payment_type) in [
            (
                AddressScheme::Unified,
                crate::PaymentAddressType::NativeSegwit,
            ),
            (AddressScheme::Dual, crate::PaymentAddressType::NativeSegwit),
            (AddressScheme::Dual, crate::PaymentAddressType::NestedSegwit),
        ] {
            for mode in [crate::DerivationMode::Account, crate::DerivationMode::Index] {
                let (mut wallet, entry) =
                    account_mismatch_fixture_for_mode(scheme, payment_type, mode);
                let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
                let error = wallet
                    .apply_generic_psbt_review_with_accounts(
                        account_mismatch_resolved(capture),
                        &[0, 1],
                    )
                    .unwrap_err();
                assert_eq!(parse(&error).unwrap().account_index, 0);
                assert!(wallet.generic_reviews.is_empty());
            }
        }
        for case in [
            "valid",
            "hidden",
            "current-only",
            "implicit",
            "unknown-selected",
            "stale",
            "forged-parent",
            "invalid-roster",
            "active-selected",
            "multiple-targets",
        ] {
            let (mut wallet, mut entry) = account_mismatch_fixture();
            if case == "implicit" {
                entry.operations = None;
                entry.options.sign_inputs = None;
            }
            if case == "unknown-selected" {
                let (_, original, _) = setup(AddressScheme::Unified);
                let mut psbt = decode(&entry.psbt);
                psbt.unsigned_tx
                    .input
                    .push(original.unsigned_tx.input[0].clone());
                psbt.inputs.push(original.inputs[0].clone());
                entry.psbt = encode(&psbt);
                entry.operations = None;
                entry.options.sign_inputs = Some(vec![1]);
            }
            if case == "active-selected" || case == "multiple-targets" {
                let mut psbt = decode(&entry.psbt);
                let mut parent = psbt.inputs[0].non_witness_utxo.clone().unwrap();
                parent.output[0].script_pubkey = if case == "active-selected" {
                    wallet.peek_taproot_address(0).script_pubkey()
                } else {
                    wallet.get_account_range(2, 1).unwrap()[0]
                        .taproot_address
                        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                        .unwrap()
                        .require_network(bitcoin::Network::Regtest)
                        .unwrap()
                        .script_pubkey()
                };
                psbt.unsigned_tx.input.push(bitcoin::TxIn {
                    previous_output: OutPoint::new(parent.compute_txid(), 0),
                    ..Default::default()
                });
                psbt.inputs.push(bitcoin::psbt::Input {
                    witness_utxo: Some(parent.output[0].clone()),
                    non_witness_utxo: Some(parent),
                    ..Default::default()
                });
                entry.psbt = encode(&psbt);
                entry.operations = None;
                entry.options.sign_inputs = Some(vec![0, 1]);
                if case == "active-selected" {
                    assert!(!wallet.owns_output_script(&psbt.spend_utxo(0).unwrap().script_pubkey));
                    assert!(wallet.owns_output_script(&psbt.spend_utxo(1).unwrap().script_pubkey));
                    assert_eq!(
                        entry.effective_options().unwrap().sign_inputs,
                        Some(vec![0, 1])
                    );
                }
            }
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let mut resolved = account_mismatch_resolved(capture);
            if case == "stale" {
                wallet.asset_data_generation += 1;
            }
            if case == "forged-parent" {
                for parent in resolved.foreign_transactions.values_mut() {
                    parent.output[0].value = Amount::from_sat(1);
                }
            }
            let roster = match case {
                "hidden" => vec![],
                "current-only" => vec![1],
                "invalid-roster" => vec![crate::MAX_DISCOVERY_ACCOUNTS],
                "multiple-targets" => vec![0, 1, 2],
                _ => vec![0, 1],
            };
            let result = wallet.apply_generic_psbt_review_with_accounts(resolved, &roster);
            let error = result.unwrap_err();
            if case == "valid" {
                assert_eq!(
                    parse(&error)
                        .unwrap_or_else(|| panic!("expected navigation, received {error}")),
                    crate::review_facts::ReviewAccountMismatchV1 {
                        version: 1,
                        account_index: 0,
                        input_index: 0
                    }
                );
                assert!(!error.contains(&entry.psbt));
            } else {
                assert!(
                    parse(&error).is_none(),
                    "{case} must not produce account navigation"
                );
            }
            assert!(wallet.generic_reviews.is_empty());
            assert!(wallet
                .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                    version: 1,
                    entries: vec![entry],
                    review: None
                })
                .is_err());
        }
        for mode in [crate::DerivationMode::Account, crate::DerivationMode::Index] {
            let (mut wallet, mut entry) = account_mismatch_fixture_for_mode(
                AddressScheme::Unified,
                crate::PaymentAddressType::NativeSegwit,
                mode,
            );
            let (owner, _, _) = setup(AddressScheme::Unified);
            let mut psbt = decode(&entry.psbt);
            let mut parent = psbt.inputs[0].non_witness_utxo.clone().unwrap();
            parent.output[0].script_pubkey = owner.peek_taproot_address(2).script_pubkey();
            psbt.unsigned_tx.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
            psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
            psbt.inputs[0].non_witness_utxo = Some(parent);
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let error = wallet
                .apply_generic_psbt_review_with_accounts(
                    account_mismatch_resolved(capture),
                    &[0, 1],
                )
                .unwrap_err();
            assert!(
                parse(&error).is_none(),
                "nonprimary/uninstalled child must retain generic refusal"
            );
            assert!(wallet.generic_reviews.is_empty());
            assert!(wallet
                .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                    version: 1,
                    entries: vec![entry],
                    review: None
                })
                .is_err());
        }
        let (mut wallet, mut entry) = account_mismatch_fixture();
        let mut psbt = decode(&entry.psbt);
        psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey =
            wallet.peek_taproot_address(0).script_pubkey();
        entry.psbt = encode(&psbt);
        assert!(
            wallet.capture_generic_psbt_review(&entry).is_err(),
            "contradictory witness metadata must refuse before account navigation"
        );
        // The existing public wrapper retains its generic refusal contract.
        let (mut wallet, entry) = account_mismatch_fixture();
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        assert!(parse(
            &wallet
                .apply_generic_psbt_review(account_mismatch_resolved(capture))
                .unwrap_err()
        )
        .is_none());
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn account_mismatch_waits_for_the_existing_confirmed_parent_resolver() {
        for case in ["valid", "unconfirmed", "missing", "wrong-parent", "spent"] {
            let (mut wallet, entry) = account_mismatch_fixture();
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let parent = capture.psbt.inputs[0].non_witness_utxo.clone().unwrap();
            let outpoint = OutPoint::new(parent.compute_txid(), 0);
            let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
            for (path, body) in [
                ("/blocks/tip/height", "100".into()),
                ("/blockheight", "100".into()),
                (
                    "/block-height/0",
                    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                        .block_hash()
                        .to_string(),
                ),
                ("/block-height/100", "00".repeat(32)),
            ] {
                server
                    .mock("GET", path)
                    .with_body(body)
                    .create_async()
                    .await;
            }
            let mut raw = parent.clone();
            if case == "wrong-parent" {
                raw.output[0].value = Amount::from_sat(1);
            }
            server
                .mock("GET", format!("/tx/{}/raw", outpoint.txid).as_str())
                .with_status(if case == "missing" { 404 } else { 200 })
                .with_body(bitcoin::consensus::serialize(&raw))
                .create_async()
                .await;
            server.mock("GET",format!("/tx/{}/status",outpoint.txid).as_str())
                .with_body(serde_json::json!({"confirmed":case!="unconfirmed","block_height":100,"block_hash":"00".repeat(32),"block_time":1}).to_string()).create_async().await;
            server
                .mock("GET", format!("/tx/{}/outspend/0", outpoint.txid).as_str())
                .with_body(serde_json::json!({"spent":case=="spent"}).to_string())
                .create_async()
                .await;
            let address = bitcoin::Address::from_script(
                &parent.output[0].script_pubkey,
                bitcoin::Network::Regtest,
            )
            .unwrap();
            server.mock("POST","/outputs").with_body(serde_json::json!([{"indexed":true,"outpoint":outpoint.to_string(),"transaction":outpoint.txid.to_string(),"value":20_000,"sat_ranges":[[10,20010]],"address":address.to_string(),"inscriptions":[],"runes":{}}]).to_string()).create_async().await;
            let resolved = capture
                .resolve(
                    &crate::ordinals::OrdClient::new(server.url()),
                    &server.url(),
                )
                .await;
            if case == "valid" {
                let error = wallet
                    .apply_generic_psbt_review_with_accounts(resolved.unwrap(), &[0, 1])
                    .unwrap_err();
                assert!(
                    crate::review_facts::parse_review_account_mismatch_error(&error).is_some(),
                    "expected navigation, received {error}"
                );
            } else {
                let error = resolved
                    .err()
                    .expect("parent evidence must refuse before navigation");
                assert!(crate::review_facts::parse_review_account_mismatch_error(&error).is_none());
                assert!(crate::review_facts::parse_review_blocked_error(&error).is_some());
            }
            assert!(wallet.generic_reviews.is_empty());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_facts_are_core_owned_generic_and_wording_independent() {
        use crate::review_facts::{derive_review_facts, FindingCode};
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            for foreign_mode in [0u32, 1, 131] {
                let (mut wallet, mut entry, foreign) = generic_fixture(scheme);
                let mut psbt = decode(&entry.psbt);
                psbt.inputs[0].sighash_type =
                    Some(bitcoin::psbt::PsbtSighashType::from_u32(foreign_mode));
                // Presentation depends on commitments, not presence of the
                // synthetic SINGLE signature from the original fixture.
                psbt.inputs[0].tap_key_sig = None;
                entry.psbt = encode(&psbt);
                let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
                let review = wallet
                    .apply_generic_psbt_review(generic_resolved(capture, foreign.clone(), true))
                    .unwrap();
                let request = PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                };
                let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
                let facts = &plan.entries[0].review_facts;
                let mut forged = serde_json::to_value(&request).unwrap();
                forged["entries"][0]["reviewFacts"] = serde_json::to_value(facts).unwrap();
                assert!(
                    PsbtBatchRequestV1::from_json(&forged.to_string()).is_err(),
                    "host facts are never request authority"
                );
                assert_eq!(facts.level, crate::ordinals::shield::WarningLevel::Safe);
                assert!(facts.informational_only);
                assert_eq!(
                    facts.incoming_postage_allocations.as_ref().unwrap()[&0].from_wallet_sats,
                    0
                );
                assert_eq!(facts.findings, review.analysis.findings);
                let mut renamed = review.analysis.clone();
                renamed.warnings = vec!["Localized wording is display only".into()];
                let actual = derive_review_facts(
                    &psbt,
                    &renamed,
                    &plan.entries[0].operations,
                    |script| wallet.owns_output_script(script),
                    false,
                );
                assert_eq!(&actual, facts);
                let mut changed = request.clone();
                changed.entries[0].caption = Some("Different provider and origin claim".into());
                let capture = wallet
                    .capture_generic_psbt_review(&changed.entries[0])
                    .unwrap();
                let parent = foreign.clone();
                let mut equivalent = generic_resolved(capture, parent, true);
                equivalent.sources_sha256 =
                    sources_hash("https://provider-two.test", "https://chain-two.test");
                wallet.apply_generic_psbt_review(equivalent).unwrap();
                assert_eq!(
                    wallet.preflight_psbt_batch_plan(&changed).unwrap().entries[0].review_facts,
                    *facts
                );
                let mut unsafe_analysis = review.analysis.clone();
                unsafe_analysis
                    .findings
                    .push(crate::review_facts::ReviewFindingV1::new(
                        FindingCode::SighashNone,
                        crate::ordinals::shield::WarningLevel::Danger,
                        Some(0),
                    ));
                assert_eq!(
                    derive_review_facts(
                        &psbt,
                        &unsafe_analysis,
                        &plan.entries[0].operations,
                        |script| wallet.owns_output_script(script),
                        false
                    )
                    .level,
                    crate::ordinals::shield::WarningLevel::Danger
                );
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_incoming_interval_proof_refuses_tail_padding_and_split_postage() {
        use crate::review_facts::derive_review_facts;
        let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        let review = wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
            .unwrap();
        let request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry.clone()],
        };
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        let psbt = decode(&entry.psbt);
        for change in 0..6 {
            let mut a = review.analysis.clone();
            match change {
                0 => {
                    a.outputs[0].value += 1;
                    a.outputs[1].value -= 1;
                }
                1 => {
                    a.outputs[0].value -= 1;
                    a.outputs[1].value += 1;
                }
                2 => a.inputs[1]
                    .inscriptions
                    .push("unclassified-wallet-asset".into()),
                3 => a.assets_verified = false,
                4 => a.sat_flow_reliable = false,
                _ => {
                    a.findings.push(crate::review_facts::ReviewFindingV1::new(
                        crate::review_facts::FindingCode::UnknownInputValue,
                        crate::ordinals::shield::WarningLevel::Warn,
                        None,
                    ));
                }
            }
            let facts = derive_review_facts(
                &psbt,
                &a,
                &plan.entries[0].operations,
                |script| wallet.owns_output_script(script),
                false,
            );
            assert!(!facts.informational_only, "case {change}");
            assert_ne!(
                facts.level,
                crate::ordinals::shield::WarningLevel::Safe,
                "case {change}"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_actual_alignment_and_colocated_postage_have_no_amount_threshold() {
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
        for alignment in [1000u64, 1001, 100_000] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            let mut psbt = decode(&entry.psbt);
            let mut funded = psbt.inputs[1].non_witness_utxo.clone().unwrap();
            funded.input[0].previous_output =
                OutPoint::new(bitcoin::Txid::from_byte_array([90; 32]), 0);
            funded.output[0].value = Amount::from_sat(alignment);
            let mut graph = TxGraph::<ConfirmationBlockTime>::default();
            let _ = graph.insert_tx(funded.clone());
            let _ = graph.insert_anchor(
                funded.compute_txid(),
                ConfirmationBlockTime {
                    block_id: BlockId {
                        height: 100,
                        hash: bitcoin::BlockHash::all_zeros(),
                    },
                    confirmation_time: 1000,
                },
            );
            wallet
                .payment_wallet
                .as_mut()
                .unwrap()
                .apply_update(bdk_wallet::Update {
                    tx_update: graph.into(),
                    ..Default::default()
                })
                .unwrap();
            psbt.unsigned_tx.input[1].previous_output = OutPoint::new(funded.compute_txid(), 0);
            psbt.inputs[1].witness_utxo = Some(funded.output[0].clone());
            psbt.inputs[1].non_witness_utxo = Some(funded);
            psbt.inputs[0].tap_key_sig = None;
            psbt.unsigned_tx.input.swap(0, 1);
            psbt.inputs.swap(0, 1);
            psbt.unsigned_tx.output[0].value = Amount::from_sat(20_000 + alignment);
            psbt.unsigned_tx.output.truncate(2);
            psbt.outputs.truncate(2);
            entry.options.sign_inputs = Some(vec![0]);
            entry.psbt = encode(&psbt);
            ready_utxos(&mut wallet);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            wallet
                .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                .unwrap();
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            let facts = wallet
                .preflight_psbt_batch_plan(&request)
                .unwrap()
                .entries
                .remove(0)
                .review_facts;
            assert_eq!(facts.level, crate::ordinals::shield::WarningLevel::Safe);
            assert_eq!(
                facts.incoming_postage_allocations.unwrap()[&0],
                crate::review_facts::IncomingPostageAllocationV1 {
                    output_value_sats: 20_000 + alignment,
                    from_wallet_sats: alignment
                }
            );
        }
        let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Dual, 2);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let review = wallet
            .apply_purchase_review(resolved(capture, foreign, true))
            .unwrap();
        assert_eq!(review.action.item_count, 2);
        entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
        let request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry],
        };
        let facts = wallet
            .preflight_psbt_batch_plan(&request)
            .unwrap()
            .entries
            .remove(0)
            .review_facts;
        assert!(facts.informational_only);
        assert_eq!(
            facts.incoming_postage_allocations.unwrap()[&0].output_value_sats,
            20_000
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_actual_tail_padding_is_cautious_and_postage_escape_refuses() {
        for extra in [true, false] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            let mut psbt = decode(&entry.psbt);
            psbt.inputs[0].tap_key_sig = None;
            psbt.unsigned_tx.output[0].value =
                Amount::from_sat(if extra { 20_001 } else { 19_999 });
            psbt.unsigned_tx.output[2].value =
                Amount::from_sat(if extra { 19_999 } else { 20_001 });
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let result = wallet.apply_generic_psbt_review(generic_resolved(capture, foreign, true));
            if !extra {
                assert!(matches!(result,Err(error) if error=="generic.postage_not_preserved"));
                continue;
            }
            let analysis = result.unwrap().analysis;
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(
                plan.entries[0].review_facts.level,
                crate::ordinals::shield::WarningLevel::Warn
            );
            assert!(!plan.entries[0].review_facts.informational_only);
            assert!(analysis
                .findings
                .iter()
                .any(|f| f.code == crate::review_facts::FindingCode::PostageChanged));
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_foreign_default_is_script_qualified_and_missing_is_not_zero() {
        for taproot in [false, true] {
            for mode in [None, Some(0u32), Some(1)] {
                let (mut wallet, mut entry, mut foreign) = generic_fixture(AddressScheme::Dual);
                if !taproot {
                    foreign.output[0].script_pubkey = bitcoin::ScriptBuf::new_p2wpkh(
                        &bitcoin::WPubkeyHash::from_byte_array([3; 20]),
                    );
                }
                let mut psbt = decode(&entry.psbt);
                psbt.unsigned_tx.input[0].previous_output =
                    OutPoint::new(foreign.compute_txid(), 0);
                psbt.inputs[0].non_witness_utxo = Some(foreign.clone());
                psbt.inputs[0].witness_utxo = Some(foreign.output[0].clone());
                psbt.inputs[0].tap_key_sig = None;
                psbt.inputs[0].tap_internal_key = None;
                psbt.inputs[0].tap_merkle_root = None;
                psbt.inputs[0].tap_key_origins.clear();
                psbt.inputs[0].tap_scripts.clear();
                psbt.inputs[0].sighash_type = mode.map(bitcoin::psbt::PsbtSighashType::from_u32);
                entry.psbt = encode(&psbt);
                let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
                wallet
                    .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                    .unwrap();
                let mut request = PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry],
                };
                let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
                let ordinary = mode == Some(1) || (taproot && mode == Some(0));
                assert_eq!(
                    plan.entries[0].review_facts.informational_only, ordinary,
                    "taproot={taproot},mode={mode:?}"
                );
                assert_eq!(
                    plan.entries[0].review_facts.level,
                    if ordinary {
                        crate::ordinals::shield::WarningLevel::Safe
                    } else {
                        crate::ordinals::shield::WarningLevel::Warn
                    }
                );
                assert!(plan.entries[0].operations.iter().all(|operation|operation.sighash==1),"selected native ECDSA omission resolves to ALL, independently of foreign metadata");
                request.review = Some(plan.review_binding());
                wallet.sign_psbt_batch(&request).unwrap();
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_unselected_owned_ecdsa_zero_is_not_default() {
        for mode in [None, Some(0u32), Some(1)] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            let mut psbt = decode(&entry.psbt);
            psbt.inputs[2].sighash_type = mode.map(bitcoin::psbt::PsbtSighashType::from_u32);
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            wallet
                .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                .unwrap();
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(
                plan.entries[0].review_facts.informational_only,
                mode != Some(0)
            );
            assert_eq!(
                plan.entries[0].review_facts.level,
                if mode == Some(0) {
                    crate::ordinals::shield::WarningLevel::Warn
                } else {
                    crate::ordinals::shield::WarningLevel::Safe
                }
            );
            request.review = Some(plan.review_binding());
            wallet.sign_psbt_batch(&request).unwrap();
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn typed_review_public_wasm_wrapper_preserves_actual_stale_marker() {
        use crate::{
            DerivationMode, PaymentAddressType, WalletMaterial, WalletState, ZincWasmWallet,
            VITALITY_MAGIC,
        };
        use std::{
            cell::{Cell, RefCell},
            rc::Rc,
        };
        let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
            .unwrap();
        let handle = ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            sync_reads: Default::default(),
            material: WalletMaterial::Hardware {
                fingerprint: [0; 4],
            },
            state: Cell::new(WalletState {
                network: bitcoin::Network::Regtest,
                scheme: AddressScheme::Dual,
                derivation_mode: DerivationMode::Account,
                payment_address_type: PaymentAddressType::NativeSegwit,
                account_index: 0,
            }),
            vitality: VITALITY_MAGIC,
        };
        let entry_json = serde_json::to_string(&entry).unwrap();
        assert!(handle
            .get_generic_psbt_review(&entry_json, "https://ord.test", "https://chain.test")
            .is_ok());
        let thrown = handle
            .get_generic_psbt_review(&entry_json, "https://different.test", "https://chain.test")
            .unwrap_err();
        let text = thrown
            .as_string()
            .expect("actual public wrapper string error");
        let parsed = crate::review_facts::parse_review_blocked_error(&text)
            .expect("closed marker survives JsValue");
        assert_eq!(
            parsed.code,
            crate::review_facts::ReviewBlockedCodeV1::ReviewStale
        );
        assert_eq!(
            parsed.ownership,
            crate::review_facts::ReviewInputOwnershipV1::Unknown
        );
        assert_eq!(parsed.input_index, None);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_actual_foreign_modes_never_mask_unknown_bits() {
        for mode in [2u32, 3, 129, 0xa3, 0x183, u32::MAX] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            let mut psbt = decode(&entry.psbt);
            psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(mode));
            psbt.inputs[0].tap_key_sig = None;
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            if wallet
                .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                .is_err()
            {
                continue;
            }
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            if let Ok(plan) = wallet.preflight_psbt_batch_plan(&request) {
                assert_ne!(
                    plan.entries[0].review_facts.level,
                    crate::ordinals::shield::WarningLevel::Safe,
                    "mode {mode}"
                );
                assert!(
                    !plan.entries[0].review_facts.informational_only,
                    "mode {mode}"
                );
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_actual_asset_context_keeps_owned_and_received_coassets_cautious() {
        for owned in [false, true] {
            for rune in [false, true] {
                let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
                let psbt = decode(&entry.psbt);
                let outpoint = if owned {
                    psbt.unsigned_tx.input[1].previous_output
                } else {
                    psbt.unsigned_tx.input[0].previous_output
                };
                let rare = crate::ordinals::client::RareSatSummary {
                    count: 1,
                    highest_rarity: "uncommon".into(),
                    sats: vec![crate::ordinals::client::RareSatLocation {
                        number: 5_000_000_000,
                        offset: 0,
                        rarity: "uncommon".into(),
                    }],
                };
                if owned {
                    if rune {
                        wallet
                            .outpoint_runes
                            .insert(outpoint, vec![("100:1".into(), 25)]);
                    } else {
                        wallet.rare_sat_outpoints.insert(outpoint, rare.clone());
                    }
                    ready_utxos(&mut wallet);
                }
                let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
                let mut proof = generic_resolved(capture, foreign, true);
                if !owned {
                    if rune {
                        proof
                            .foreign_assets
                            .outpoint_runes
                            .insert(outpoint, vec![("100:1".into(), 25)]);
                    } else {
                        proof
                            .foreign_assets
                            .rare_sat_outpoints
                            .insert(outpoint, rare);
                    }
                }
                let review = wallet.apply_generic_psbt_review(proof).unwrap();
                assert!(review.analysis.inputs.iter().any(|i| if rune {
                    !i.runes.is_empty()
                } else {
                    !i.rare_sats.is_empty()
                }));
                assert!(review.analysis.outputs.iter().any(|o| if rune {
                    !o.runes.is_empty()
                } else {
                    !o.rare_sats.is_empty()
                }));
                let request = PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry],
                };
                let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
                assert_ne!(
                    plan.entries[0].review_facts.level,
                    crate::ordinals::shield::WarningLevel::Safe,
                    "owned={owned},rune={rune}"
                );
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_actual_encoding_refusals_and_trailing_caution_preserve_eligibility() {
        for kind in [
            "trailing",
            "duplicate",
            "noncanonical",
            "truncated",
            "version",
            "empty",
            "bad-mode-key",
            "bad-mode-value",
        ] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            // Carry the actual public parent: the pre-existing sealed-proof
            // lookup intentionally does not normalize a raw suffix into a
            // cache match when a foreign parent is omitted.
            let mut complete = decode(&entry.psbt);
            complete.inputs[0].non_witness_utxo = Some(foreign.clone());
            entry.psbt = encode(&complete);
            let mut bytes = STANDARD.decode(&entry.psbt).unwrap();
            let mode = [1u8, 3, 4, 131, 0, 0, 0];
            let pos = bytes.windows(mode.len()).position(|w| w == mode).unwrap();
            match kind {
                "trailing" => bytes.push(0),
                "duplicate" => {
                    bytes.splice(pos..pos, mode);
                }
                "noncanonical" => {
                    bytes.splice(pos..=pos, [253u8, 1, 0]);
                }
                "truncated" => {
                    bytes.pop();
                }
                "version" => {
                    bytes.splice(5..5, [1u8, 251, 4, 2, 0, 0, 0]);
                }
                "empty" => bytes = b"psbt\xff\x00".to_vec(),
                "bad-mode-key" => {
                    bytes.splice(pos..pos + 2, [2u8, 3, 0]);
                }
                "bad-mode-value" => {
                    bytes.splice(pos..pos + 7, [1u8, 3, 3, 131, 0, 0]);
                }
                _ => unreachable!(),
            }
            entry.psbt = STANDARD.encode(&bytes);
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry.clone()],
            };
            if kind != "trailing" {
                assert!(request.validate().is_err(), "malformed {kind}");
                continue;
            }
            request.validate().unwrap();
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let review = wallet
                .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                .unwrap();
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(
                plan.entries[0].review_facts.level,
                crate::ordinals::shield::WarningLevel::Warn
            );
            assert_eq!(
                plan.entries[0].review_facts.findings,
                review.analysis.findings
            );
            assert!(review
                .analysis
                .findings
                .iter()
                .any(|f| f.code == crate::review_facts::FindingCode::TrailingPsbtData));
            request.review = Some(plan.review_binding());
            wallet.sign_psbt_batch(&request).unwrap();
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_review_owned_and_declared_purchase_original_suffix_remains_cautious() {
        let (mut wallet, mut psbt, _) = setup(AddressScheme::Dual);
        ready_utxos(&mut wallet);
        psbt.unsigned_tx.input.remove(0);
        psbt.inputs.remove(0);
        psbt.unsigned_tx.output[0].value = Amount::from_sat(39_000);
        let mut entry = batch_entry("owned-suffix", &psbt, 0, false);
        let mut raw = STANDARD.decode(&entry.psbt).unwrap();
        raw.push(0);
        entry.psbt = STANDARD.encode(raw);
        let mut request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry.clone()],
        };
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        let analysis: AnalysisResult =
            serde_json::from_str(&wallet.analyze_psbt(&entry.psbt).unwrap()).unwrap();
        assert_eq!(plan.entries[0].review_facts.findings, analysis.findings);
        assert_eq!(
            plan.entries[0].review_facts.level,
            crate::ordinals::shield::WarningLevel::Warn
        );
        request.review = Some(plan.review_binding());
        wallet.sign_psbt_batch(&request).unwrap();
        let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Dual, 1);
        let mut complete = decode(&entry.psbt);
        complete.inputs[0].non_witness_utxo = Some(foreign.clone());
        entry.psbt = encode(&complete);
        let mut raw = STANDARD.decode(&entry.psbt).unwrap();
        raw.push(0);
        entry.psbt = STANDARD.encode(raw);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let review = wallet
            .apply_purchase_review(resolved(capture, foreign, false))
            .unwrap();
        entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
        let mut request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry],
        };
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(
            plan.entries[0].review_facts.findings,
            review.analysis.findings
        );
        assert_eq!(
            plan.entries[0].review_facts.level,
            crate::ordinals::shield::WarningLevel::Warn
        );
        assert!(plan.entries[0]
            .review_facts
            .findings
            .iter()
            .any(|f| f.code == crate::review_facts::FindingCode::TrailingPsbtData));
        request.review = Some(plan.review_binding());
        wallet.sign_psbt_batch(&request).unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    #[ignore = "Explicit synthetic current Core review export; fresh path required"]
    fn export_typed_review_contract_vectors() {
        let output =
            std::env::var("ZINC_REVIEW_FIXTURE_OUTPUT").expect("fresh output path required");
        let mut rows = Vec::new();
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            for declared in [false, true] {
                let (mut wallet, mut entry, foreign) = fixture(scheme, 1);
                let mut analysis;
                if declared {
                    let capture = wallet.capture_purchase_review(&entry).unwrap();
                    let review = wallet
                        .apply_purchase_review(resolved(capture, foreign, false))
                        .unwrap();
                    entry.purchase.as_mut().unwrap().review_id =
                        Some(review.action.review_id.clone());
                    analysis = serde_json::to_value(review.analysis).unwrap();
                    analysis["action_semantics"] = serde_json::to_value(review.action).unwrap();
                } else {
                    entry.purchase = None;
                    let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
                    let review = wallet
                        .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                        .unwrap();
                    analysis = serde_json::to_value(&review.analysis).unwrap();
                    let mut facts = serde_json::to_value(review).unwrap();
                    facts.as_object_mut().unwrap().remove("analysis");
                    analysis["foreign_facts"] = facts;
                }
                let mut request = PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry],
                };
                let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
                request.review = Some(plan.review_binding());
                rows.push(serde_json::json!({"request":request,"analyses":[analysis],"plan":plan}));
            }
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)
            .unwrap();
        file.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
            .unwrap();
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_foreign_review_authenticates_facts_and_signs_original_selected_input() {
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            let (mut wallet, entry, foreign) = generic_fixture(scheme);
            let original = decode(&entry.psbt);
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry.clone()],
            };
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let review = wallet
                .apply_generic_psbt_review(generic_resolved(capture, foreign, true))
                .unwrap();
            assert_eq!(review.evidence_status, "verified");
            assert_eq!(review.owned_output_indices, vec![0, 2]);
            assert!(
                !review.analysis.outputs[0].is_change,
                "external receive ownership must not be inferred from change"
            );
            assert_eq!(review.analysis.fee_sats, 1000);
            assert!(review.analysis.sat_flow_reliable);
            assert!(review
                .analysis
                .inscription_destinations
                .contains_key(&format!("{}i0", "ab".repeat(32))));
            let value = serde_json::to_value(&review).unwrap();
            assert!(value.get("action").is_none());
            assert!(value["analysis"].get("action_semantics").is_none());
            assert_eq!(
                wallet
                    .generic_psbt_review_for_sources(
                        &entry,
                        "https://ord.test/",
                        "https://chain.test"
                    )
                    .unwrap()
                    .review_id,
                review.review_id
            );
            assert!(wallet
                .generic_psbt_review_for_sources(&entry, "https://other.test", "https://chain.test")
                .is_err());
            request.review = Some(
                wallet
                    .preflight_psbt_batch_plan(&request)
                    .unwrap()
                    .review_binding(),
            );
            let result = wallet.sign_psbt_batch(&request).unwrap();
            let signed = decode(&result[0].psbt);
            assert_eq!(signed.inputs[0], original.inputs[0]);
            assert_eq!(signed.inputs[2], original.inputs[2]);
            assert_eq!(signed.outputs, original.outputs);
            assert_eq!(signed.unsigned_tx, original.unsigned_tx);
            verify_selected(&signed, 1);
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_binds_controls_original_bytes_and_expiry() {
        let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        let review = wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign, false))
            .unwrap();
        for case in 0..4 {
            let mut changed = entry.clone();
            match case {
                0 => changed.id.push('x'),
                1 => changed.options.finalize = true,
                2 => changed.options.sign_inputs = Some(vec![2]),
                3 => {
                    let mut psbt = decode(&entry.psbt);
                    psbt.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
                    changed.psbt = encode(&psbt);
                }
                _ => unreachable!(),
            }
            assert!(wallet
                .generic_psbt_review_for_sources(&changed, "https://ord.test", "https://chain.test")
                .is_err());
            assert!(wallet
                .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![changed]
                })
                .is_err());
        }
        wallet
            .generic_reviews
            .get_mut(&review.review_id)
            .unwrap()
            .observed_at = 0;
        assert!(wallet
            .generic_psbt_review_for_sources(&entry, "https://ord.test", "https://chain.test")
            .is_err());
        assert!(wallet
            .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry]
            })
            .is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_rejects_context_races_at_apply_and_use() {
        for case in 0..8 {
            for after_apply in [false, true] {
                let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
                crate::review_authority::use_hardware_profile(&mut wallet);
                let capture = wallet.capture_external_generic_psbt_review(&entry).unwrap();
                let proof = generic_resolved(capture, foreign, false);
                if after_apply {
                    wallet.apply_generic_psbt_review(proof).unwrap();
                    mutate_external_profile(&mut wallet, case);
                    assert!(
                        wallet
                            .generic_psbt_review_for_sources(
                                &entry,
                                "https://ord.test",
                                "https://chain.test"
                            )
                            .is_err(),
                        "case {case}"
                    );
                } else {
                    mutate_external_profile(&mut wallet, case);
                    assert!(
                        wallet.apply_generic_psbt_review(proof).is_err(),
                        "case {case}"
                    );
                }
            }
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_rejects_wrong_parent_and_foreign_postage_split() {
        for case in 0..4 {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            if case == 2 {
                let mut psbt = decode(&entry.psbt);
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999);
                entry.psbt = encode(&psbt);
            }
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let mut resolved = generic_resolved(capture, foreign, true);
            if case == 0 {
                resolved.foreign_transactions.clear();
            }
            if case == 1 {
                resolved
                    .foreign_transactions
                    .values_mut()
                    .next()
                    .unwrap()
                    .output[0]
                    .value = Amount::from_sat(1);
            }
            if case == 3 {
                resolved
                    .foreign_transactions
                    .values_mut()
                    .next()
                    .unwrap()
                    .input[0]
                    .witness = bitcoin::Witness::from_slice(&[vec![0u8; MAX_GENERIC_PARENT_BYTES]]);
            }
            assert!(
                wallet.apply_generic_psbt_review(resolved).is_err(),
                "case {case}"
            );
            assert!(wallet.generic_reviews.is_empty());
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_refresh_retires_the_approved_plan_and_own_only_needs_no_lookup() {
        let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        let first = wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign.clone(), false))
            .unwrap();
        let mut request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry.clone()],
        };
        request.review = Some(
            wallet
                .preflight_psbt_batch_plan(&request)
                .unwrap()
                .review_binding(),
        );
        let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
        assert!(wallet.sign_psbt_batch(&request).is_err());
        let second = wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign, false))
            .unwrap();
        assert_ne!(first.review_id, second.review_id);
        assert!(wallet.sign_psbt_batch(&request).is_err());
        let mut own = decode(&entry.psbt);
        own.unsigned_tx.input.remove(0);
        own.inputs.remove(0);
        own.unsigned_tx.output = vec![TxOut {
            value: Amount::from_sat(39_000),
            script_pubkey: own.inputs[1]
                .witness_utxo
                .as_ref()
                .unwrap()
                .script_pubkey
                .clone(),
        }];
        own.outputs = vec![Default::default()];
        let own_entry = batch_entry("own-only", &own, 0, false);
        let count = wallet.generic_reviews.len();
        assert!(
            matches!(wallet.capture_generic_psbt_review(&own_entry),Err(e) if e=="generic.not_required")
        );
        assert!(
            matches!(wallet.generic_psbt_review_for_sources(&own_entry,"https://ord.test","https://chain.test"),Err(e) if e=="generic.not_required")
        );
        assert_eq!(wallet.generic_reviews.len(), count);
        wallet
            .preflight_psbt_batch_plan(&PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![own_entry],
            })
            .unwrap();
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_late_capture_cannot_replace_a_newer_request_review() {
        for late_after_apply in [false, true] {
            let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
            let older = wallet.capture_generic_psbt_review(&entry).unwrap();
            let older = generic_resolved(older, foreign.clone(), false);
            let newer = wallet.capture_generic_psbt_review(&entry).unwrap();
            let newer = generic_resolved(newer, foreign, false);
            let latest = if late_after_apply {
                let latest = wallet.apply_generic_psbt_review(newer).unwrap();
                assert!(wallet.apply_generic_psbt_review(older).is_err());
                latest
            } else {
                assert!(wallet.apply_generic_psbt_review(older).is_err());
                wallet.apply_generic_psbt_review(newer).unwrap()
            };
            assert_eq!(
                wallet
                    .generic_psbt_review_for_sources(
                        &entry,
                        "https://ord.test",
                        "https://chain.test"
                    )
                    .unwrap()
                    .review_id,
                latest.review_id
            );
            assert_eq!(wallet.generic_reviews.len(), 1);
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn generic_review_public_hardware_authority_is_distinct_and_revocable() {
        let (mut wallet, entry, foreign) = generic_fixture(AddressScheme::Dual);
        assert!(wallet.capture_external_generic_psbt_review(&entry).is_err());
        crate::review_authority::use_hardware_profile(&mut wallet);
        assert!(wallet.capture_generic_psbt_review(&entry).is_err());
        let capture = wallet.capture_external_generic_psbt_review(&entry).unwrap();
        wallet
            .apply_generic_psbt_review(generic_resolved(capture, foreign, false))
            .unwrap();
        let prepared = decode(&wallet.external_generic_psbt(&entry).unwrap());
        assert!(prepared.inputs[0].non_witness_utxo.is_some());
        let request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry.clone()],
        };
        wallet.preflight_external_psbt_batch_plan(&request).unwrap();
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        wallet.invalidate_interoperability_reviews();
        assert!(wallet.external_generic_psbt(&entry).is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn external_purchase_review_uses_public_profile_without_enabling_hot_signing() {
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            let (mut wallet, mut entry, foreign) = fixture(scheme, 2);
            assert!(wallet.capture_external_purchase_review(&entry).is_err());
            crate::review_authority::use_hardware_profile(&mut wallet);
            assert!(wallet.capture_purchase_review(&entry).is_err());
            for branch in std::iter::once(&wallet.vault_wallet).chain(wallet.payment_wallet.iter())
            {
                for chain in [
                    bdk_wallet::KeychainKind::External,
                    bdk_wallet::KeychainKind::Internal,
                ] {
                    #[allow(deprecated)] // Still the proof that no signer is persisted.
                    let signers = branch.get_signers(chain);
                    assert_eq!(signers.ids().len(), 0);
                }
            }
            let original = entry.psbt.clone();
            let capture = wallet.capture_external_purchase_review(&entry).unwrap();
            let review = wallet
                .apply_purchase_review(resolved(capture, foreign, false))
                .unwrap();
            assert_eq!(review.action.item_count, 2);
            assert_eq!(review.action.acquired_output_value_sats, 20_000);
            assert_eq!(review.action.miner_fee_sats, 1000);
            entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
            let mut batch = PsbtBatchRequestV1 {
                version: 1,
                entries: vec![entry],
                review: None,
            };
            let plan = wallet.preflight_external_psbt_batch_plan(&batch).unwrap();
            assert_eq!(plan.entries[0].operations.len(), 1);
            assert_eq!(plan.entries[0].operations[0].input_index, 1);
            batch.review = Some(plan.review_binding());
            wallet.preflight_external_psbt_batch_plan(&batch).unwrap();
            assert!(wallet.preflight_psbt_batch(&batch).is_err());
            assert!(wallet.sign_psbt_batch(&batch).is_err());
            assert!(wallet
                .sign_psbt(&original, Some(batch.entries[0].options.clone()))
                .is_err());
            assert_eq!(batch.entries[0].psbt, original);
            assert_eq!(wallet.purchase_reviews.len(), 1);
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn ordinary_external_batch_binding_cannot_reuse_software_review_state() {
        let (mut wallet, psbt, _) = setup(AddressScheme::Dual);
        ready_utxos(&mut wallet);
        let mut batch = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![
                batch_entry("one", &psbt, 1, false),
                batch_entry("two", &psbt, 2, true),
            ],
            review: None,
        };
        prepare_generic_fixture_reviews(&mut wallet, &batch.entries).unwrap();
        let software = wallet.preflight_psbt_batch_plan(&batch).unwrap();
        assert!(wallet.preflight_external_psbt_batch_plan(&batch).is_err());
        crate::review_authority::use_hardware_profile(&mut wallet);
        prepare_generic_fixture_reviews(&mut wallet, &batch.entries).unwrap();
        let external = wallet.preflight_external_psbt_batch_plan(&batch).unwrap();
        assert_eq!(software.request_sha256, external.request_sha256);
        assert_ne!(software.state_sha256, external.state_sha256);
        assert_eq!(external.entries.len(), 2);
        assert!(!external.entries[0].finalize);
        assert!(external.entries[1].finalize);
        batch.review = Some(software.review_binding());
        assert!(wallet.preflight_external_psbt_batch_plan(&batch).is_err());
        batch.review = Some(external.review_binding());
        wallet.preflight_external_psbt_batch_plan(&batch).unwrap();
        assert!(wallet.sign_psbt_batch(&batch).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn external_purchase_batch_preparation_and_returns_keep_sealed_assets_and_scope() {
        use crate::external_batch::ExternalPsbtBatchEntryReturnV1;
        use crate::external_signing::{
            ExternalSignerCapabilitiesV2, ExternalSignerInputPolicyV2, ExternalSigningInputTypeV1,
            ExternalSigningOutputTypeV1,
        };
        let mut capabilities =
            ExternalSignerCapabilitiesV2::deny_all("software-device-boundary-fixture");
        capabilities.input_signing_policies = vec![
            ExternalSignerInputPolicyV2 {
                input_type: ExternalSigningInputTypeV1::P2trKeyPath,
                supported_sighash_types: [0].into(),
                default_sighash_type: 0,
            },
            ExternalSignerInputPolicyV2 {
                input_type: ExternalSigningInputTypeV1::P2wpkh,
                supported_sighash_types: [1].into(),
                default_sighash_type: 1,
            },
        ];
        capabilities.supported_output_types = [
            ExternalSigningOutputTypeV1::P2tr,
            ExternalSigningOutputTypeV1::P2wpkh,
        ]
        .into();
        capabilities.supports_external_inputs = true;
        capabilities.supports_selective_signing = true;
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            let (mut wallet, template, foreign) = fixture(scheme, 2);
            let (mut simulated_signer, _, _) = fixture(scheme, 2);
            crate::review_authority::use_hardware_profile(&mut wallet);
            let mut entries = Vec::new();
            for i in 0..2 {
                let mut entry = template.clone();
                entry.id = format!("purchase-{i}");
                entry.options.sign_inputs = Some(vec![i + 1]);
                entry.options.finalize = i == 1;
                let capture = wallet.capture_external_purchase_review(&entry).unwrap();
                let review = wallet
                    .apply_purchase_review(resolved(capture, foreign.clone(), false))
                    .unwrap();
                entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
                entries.push(entry);
            }
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                entries,
                review: None,
            };
            request.review = Some(
                wallet
                    .preflight_external_psbt_batch_plan(&request)
                    .unwrap()
                    .review_binding(),
            );
            let prepared = wallet
                .prepare_external_psbt_batch_signing_request(&request, &capabilities)
                .unwrap();
            for (original, prepared) in request.entries.iter().zip(&prepared.entries) {
                assert!(decode(&original.psbt).inputs[0].non_witness_utxo.is_none());
                assert_eq!(
                    decode(&prepared.request.prepared_psbt_base64).inputs[0]
                        .non_witness_utxo
                        .as_ref(),
                    Some(&foreign)
                );
            }
            let mut returned = Vec::new();
            for entry in &prepared.entries {
                let signed_passes = entry
                    .request
                    .device_signing_passes
                    .iter()
                    .map(|pass| {
                        simulated_signer
                            .sign_psbt(
                                &pass.psbt_base64,
                                Some(crate::SignOptions {
                                    sign_inputs: Some(pass.input_indices.clone()),
                                    finalize: false,
                                    ..Default::default()
                                }),
                            )
                            .unwrap()
                    })
                    .collect();
                returned.push(ExternalPsbtBatchEntryReturnV1 {
                    id: entry.id.clone(),
                    signed_passes,
                });
            }
            let results = wallet
                .verify_external_psbt_batch_signing_passes(&request, &returned, &capabilities)
                .unwrap();
            assert_eq!(results.len(), 2);
            for (i, result) in results.iter().enumerate() {
                let signed = decode(&result.psbt);
                let canonical = decode(&prepared.entries[i].request.prepared_psbt_base64);
                assert_eq!(signed.inputs[0], canonical.inputs[0]);
                assert_eq!(
                    signed.inputs[if i == 0 { 2 } else { 1 }],
                    canonical.inputs[if i == 0 { 2 } else { 1 }]
                );
                assert_eq!(signed.outputs, canonical.outputs);
                assert_eq!(
                    wallet
                        .purchase_review(&request.entries[i])
                        .unwrap()
                        .action
                        .item_count,
                    2
                );
                if i == 0 {
                    verify_selected(&signed, 1);
                } else {
                    assert!(signed.inputs[2].final_script_witness.is_some());
                }
            }
            wallet.asset_data_generation += 1;
            assert!(wallet
                .verify_external_psbt_batch_signing_passes(&request, &returned, &capabilities)
                .is_err());
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn external_purchase_proof_materialization_rejects_oversize_parents_before_cloning() {
        let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Dual, 1);
        crate::review_authority::use_hardware_profile(&mut wallet);
        let capture = wallet.capture_external_purchase_review(&entry).unwrap();
        let review = wallet
            .apply_purchase_review(resolved(capture, foreign.clone(), false))
            .unwrap();
        entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id.clone());
        wallet.external_purchase_psbt(&entry).unwrap();
        let parent = wallet
            .purchase_reviews
            .get_mut(&review.action.review_id)
            .unwrap()
            .foreign_transactions
            .get_mut(&foreign.compute_txid())
            .unwrap();
        // A hostile backend can attach a huge witness without changing txid.
        parent.input[0].witness.push(vec![1; 4 * 1024 * 1024]);
        assert_eq!(parent.compute_txid(), foreign.compute_txid());
        assert!(
            matches!(wallet.external_purchase_psbt(&entry),Err(e)if e=="purchase.external_proof_resource_limit")
        );
        assert!(decode(&entry.psbt).inputs[0].non_witness_utxo.is_none());
    }

    fn mutate_external_profile(wallet: &mut ZincWallet, case: usize) {
        match case {
            0 => wallet.account_index += 1,
            1 => wallet.derivation_mode = crate::DerivationMode::Index,
            2 => {
                let crate::WalletKind::Hardware { fingerprint, .. } = &mut wallet.kind else {
                    panic!("hardware fixture")
                };
                fingerprint[0] ^= 1;
            }
            3 => wallet.payment_wallet = None,
            4 => wallet.asset_data_generation += 1,
            5 => wallet.chain_observed_at_unix = Some(0),
            6 => wallet.kind = crate::WalletKind::WatchAddress(wallet.peek_taproot_address(0)),
            7 => wallet.is_syncing = true,
            _ => unreachable!(),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn external_purchase_review_rechecks_profile_and_source_context_at_apply_and_use() {
        for case in 0..8 {
            for after_apply in [false, true] {
                let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Dual, 1);
                crate::review_authority::use_hardware_profile(&mut wallet);
                let capture = wallet.capture_external_purchase_review(&entry).unwrap();
                let proof = resolved(capture, foreign, false);
                if after_apply {
                    let review = wallet.apply_purchase_review(proof).unwrap();
                    entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
                    mutate_external_profile(&mut wallet, case);
                    assert!(wallet.purchase_review(&entry).is_err(), "case {case}");
                } else {
                    mutate_external_profile(&mut wallet, case);
                    assert!(
                        matches!(wallet.apply_purchase_review(proof), Err(e) if crate::review_facts::parse_review_blocked_error(&e).is_some_and(|v|v.code==crate::review_facts::ReviewBlockedCodeV1::ReviewStale)),
                        "case {case}"
                    );
                    assert!(wallet.purchase_reviews.is_empty());
                }
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn software_purchase_capture_cannot_be_applied_after_becoming_hardware() {
        let (mut wallet, entry, foreign) = fixture(AddressScheme::Dual, 1);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let proof = resolved(capture, foreign, false);
        crate::review_authority::use_hardware_profile(&mut wallet);
        assert!(
            matches!(wallet.apply_purchase_review(proof), Err(e) if crate::review_facts::parse_review_blocked_error(&e).is_some_and(|v|v.code==crate::review_facts::ReviewBlockedCodeV1::ReviewStale))
        );
        assert!(wallet.purchase_reviews.is_empty());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn external_purchase_review_keeps_destination_postage_and_asset_set_guards() {
        for case in 0..4 {
            let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Dual, 1);
            crate::review_authority::use_hardware_profile(&mut wallet);
            let mut psbt = decode(&entry.psbt);
            if case == 0 {
                psbt.unsigned_tx.output[0].script_pubkey = foreign.output[0].script_pubkey.clone();
            }
            if case == 1 {
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999);
            }
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_external_purchase_review(&entry).unwrap();
            let mut proof = resolved(capture, foreign, false);
            if case == 2 {
                proof.foreign_assets.inscriptions[0].id = format!("{}i0", "cd".repeat(32));
            }
            if case == 3 {
                let mut hidden = proof.foreign_assets.inscriptions[0].clone();
                hidden.id = format!("{}i1", "ab".repeat(32));
                proof.foreign_assets.inscriptions.push(hidden);
            }
            assert!(wallet.apply_purchase_review(proof).is_err(), "case {case}");
            assert!(wallet.purchase_reviews.is_empty());
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn verified_purchase_binds_exact_ids_postage_and_non_taproot_amount_proofs() {
        for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
            let (mut wallet, mut entry, foreign) = fixture(scheme, 2);
            assert!(wallet
                .preflight_psbt_batch(&PsbtBatchRequestV1 {
                    review: None,
                    version: 1,
                    entries: vec![entry.clone()]
                })
                .is_err());
            let capture = wallet.capture_purchase_review(&entry).unwrap();
            let review = wallet
                .apply_purchase_review(resolved(capture, foreign, false))
                .unwrap();
            assert_eq!(review.action.item_count, 2);
            assert_eq!(review.action.input_lot_count, 1);
            assert_eq!(review.action.distinct_sat_count, 2);
            assert_eq!(review.action.acquired_output_value_sats, 20_000);
            assert_eq!(review.action.miner_fee_sats, 1000);
            assert_eq!(review.action.wallet_inputs_sats, 40_000);
            assert_eq!(review.action.wallet_outputs_sats, 40_000);
            assert_eq!(
                review.action.payment_allocation_status,
                "unknown-role-attribution"
            );
            assert_eq!(review.action.outcome, "requested");
            entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
            let mut batch = PsbtBatchRequestV1 {
                version: 1,
                entries: vec![entry.clone()],
                review: None,
            };
            batch.review = Some(
                wallet
                    .preflight_psbt_batch_plan(&batch)
                    .unwrap()
                    .review_binding(),
            );
            let result = wallet.sign_psbt_batch(&batch).unwrap();
            let signed = decode(&result[0].psbt);
            verify_selected(&signed, 1);
            assert_eq!(signed.inputs[0], decode(&entry.psbt).inputs[0]);
            assert!(
                signed.inputs[0].non_witness_utxo.is_none(),
                "foreign amount proof remains internal; caller record is preserved"
            );
            let mut changed = entry.clone();
            changed.options.sign_inputs = Some(vec![2]);
            assert!(wallet.purchase_review(&changed).is_err());
            changed = entry.clone();
            changed.caption = Some("Changed review".into());
            assert!(wallet.purchase_review(&changed).is_err());
            wallet.asset_data_generation += 1;
            assert!(wallet.purchase_review(&entry).is_err());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn same_sat_bundles_do_not_double_count_lots_or_postage() {
        let (mut wallet, entry, foreign) = fixture(AddressScheme::Unified, 3);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let review = wallet
            .apply_purchase_review(resolved(capture, foreign, true))
            .unwrap();
        assert_eq!(review.action.item_count, 3);
        assert_eq!(review.action.input_lot_count, 1);
        assert_eq!(review.action.distinct_sat_count, 1);
        assert_eq!(review.action.acquired_output_value_sats, 20_000);
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unexpected_coassets_wrong_destinations_and_postage_fees_never_get_a_purchase_label() {
        for case in [
            "extra-id",
            "wrong-id",
            "foreign-destination",
            "postage-fees",
            "postage-seller",
        ] {
            let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Unified, 1);
            let mut psbt = decode(&entry.psbt);
            if case == "foreign-destination" {
                psbt.unsigned_tx.output[0].script_pubkey = foreign.output[0].script_pubkey.clone();
            }
            if case == "postage-fees" {
                psbt.unsigned_tx.output.truncate(1);
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_000);
                psbt.outputs.truncate(1);
            }
            if case == "postage-seller" {
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999);
            }
            entry.psbt = encode(&psbt);
            let capture = wallet.capture_purchase_review(&entry).unwrap();
            let mut proof = resolved(capture, foreign, false);
            if case == "extra-id" {
                let mut extra = proof.foreign_assets.inscriptions[0].clone();
                extra.id = format!("{}i1", "ab".repeat(32));
                proof.foreign_assets.inscriptions.push(extra);
            }
            if case == "wrong-id" {
                proof.foreign_assets.inscriptions[0].id = format!("{}i0", "cd".repeat(32));
            }
            assert!(wallet.apply_purchase_review(proof).is_err(), "{case}");
            assert!(wallet.purchase_reviews.is_empty());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn context_changes_and_refresh_revoke_old_purchase_visualization_authority() {
        let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Unified, 1);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let proof = resolved(capture, foreign.clone(), false);
        wallet.account_generation += 1;
        assert!(wallet.apply_purchase_review(proof).is_err());
        wallet.account_generation -= 1;
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let review = wallet
            .apply_purchase_review(resolved(capture, foreign, false))
            .unwrap();
        entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
        assert!(wallet.purchase_review(&entry).is_ok());
        let _refresh = wallet.capture_purchase_review(&entry).unwrap();
        assert!(wallet.purchase_review(&entry).is_err());
        assert!(wallet.purchase_reviews.is_empty());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn coassets_are_visible_and_backend_or_generation_changes_revoke_purchase_reviews() {
        let (mut wallet, mut entry, foreign) = fixture(AddressScheme::Unified, 1);
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let mut proof = resolved(capture, foreign.clone(), false);
        let outpoint = OutPoint::new(foreign.compute_txid(), 0);
        proof
            .foreign_assets
            .outpoint_runes
            .insert(outpoint, vec![("100:1".into(), 25)]);
        proof.foreign_assets.rare_sat_outpoints.insert(
            outpoint,
            crate::ordinals::client::RareSatSummary {
                count: 1,
                highest_rarity: "uncommon".into(),
                sats: vec![crate::ordinals::client::RareSatLocation {
                    number: 5_000_000_000,
                    offset: 0,
                    rarity: "uncommon".into(),
                }],
            },
        );
        let review = wallet.apply_purchase_review(proof).unwrap();
        assert_eq!(review.analysis.inputs[0].runes[0].amount, "25");
        assert_eq!(review.analysis.outputs[0].runes[0].amount, "25");
        assert_eq!(review.analysis.outputs[0].rare_sats.len(), 1);
        entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id);
        wallet
            .purchase_review_for_sources(&entry, "https://ord.test", "https://chain.test")
            .unwrap();
        assert!(wallet
            .purchase_review_for_sources(&entry, "https://other.test", "https://chain.test")
            .is_err());
        let capture = wallet.capture_purchase_review(&entry).unwrap();
        let proof = resolved(capture, foreign, false);
        wallet.invalidate_interoperability_reviews();
        assert!(
            wallet.apply_purchase_review(proof).is_err(),
            "a provider-change round trip cannot revive pending observations"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn owned_mint_resolves_bound_terms_and_never_guesses_quantity() {
        for case in [
            "valid", "large", "wrong-id", "missing", "overflow", "closed", "offline", "stale",
        ] {
            let (mut wallet, entry, _) = generic_fixture(AddressScheme::Dual);
            let mut psbt = decode(&entry.psbt);
            psbt.unsigned_tx.input.remove(0);
            psbt.inputs.remove(0);
            let value = psbt.spend_utxo(0).unwrap().value.to_sat();
            psbt.unsigned_tx.output = vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ordinals::Runestone {
                        mint: Some(ordinals::RuneId { block: 1, tx: 0 }),
                        pointer: Some(1),
                        ..Default::default()
                    }
                    .encipher(),
                },
                TxOut {
                    value: Amount::from_sat(value - 500),
                    script_pubkey: wallet.peek_taproot_address(0).script_pubkey(),
                },
            ];
            psbt.outputs = vec![Default::default(); 2];
            let entry = batch_entry("mint", &psbt, 0, false);
            // An old holdings cache must not supply the requested mint's amount.
            wallet.cache_rune_infos([crate::ordinals::types::RuneInfo {
                id: "1:0".into(),
                spaced_rune: "OLD".into(),
                divisibility: 0,
                symbol: None,
                parent: None,
                terms_amount: Some("999999".into()),
                terms_cap: None,
                mintable: true,
            }]);
            assert!(wallet
                .generic_entry_requires_backend_review(&entry)
                .unwrap());
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/blocks/tip/height")
                .with_body("100")
                .create_async()
                .await;
            server
                .mock("GET", "/blockheight")
                .with_body("100")
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/0")
                .with_body(
                    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                        .block_hash()
                        .to_string(),
                )
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/100")
                .with_body("00".repeat(32))
                .create_async()
                .await;
            let amount = match case {
                "large" => u128::MAX.to_string(),
                "overflow" => format!("{}0", u128::MAX),
                _ => "1000".into(),
            };
            let lookup = server.mock("GET", "/rune/1:0").with_status(if case == "offline" { 404 } else { 200 })
                .with_body(serde_json::json!({"id": if case == "wrong-id" { "2:0" } else { "1:0" }, "mintable": case != "closed",
                  "entry":{"spaced_rune":"TEST•RUNE","divisibility":0,"terms":{"amount":if case == "missing" { serde_json::Value::Null } else {serde_json::json!(amount)}}}}).to_string())
                .expect(1).create_async().await;
            let resolved = capture
                .resolve(
                    &crate::ordinals::OrdClient::new(server.url()),
                    &server.url(),
                )
                .await
                .unwrap();
            lookup.assert_async().await;
            if case == "stale" {
                wallet.invalidate_interoperability_reviews();
            }
            let review = wallet.apply_generic_psbt_review(resolved);
            if case == "stale" {
                assert!(review.is_err());
                continue;
            }
            let analysis = review.unwrap().analysis;
            let actions = analysis.rune_actions.unwrap();
            let known = matches!(case, "valid" | "large");
            assert_eq!(actions.mint_amount_unknown, !known, "{case}");
            assert_eq!(
                actions.mint.unwrap().amount,
                known.then_some(amount.clone()),
                "{case}"
            );
            if known {
                assert_eq!(analysis.outputs[1].runes[0].amount, amount, "{case}");
                assert_eq!(
                    analysis.outputs[1].runes[0].name.as_deref(),
                    Some("TEST•RUNE")
                );
            } else {
                assert!(
                    analysis.outputs.iter().all(|out| out.runes.is_empty()),
                    "{case}"
                );
                assert_ne!(
                    analysis.warning_level,
                    crate::ordinals::shield::WarningLevel::Safe
                );
            }
            assert_eq!(
                decode(&entry.psbt).unsigned_tx,
                psbt.unsigned_tx,
                "review never edits transaction"
            );
            assert!(wallet
                .generic_psbt_review_for_sources(&entry, "https://other.test", &server.url())
                .is_err());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn generic_resolver_authenticates_network_tip_parent_unspent_and_assets() {
        let mut equivalent_provider: Option<(
            String,
            serde_json::Value,
            crate::review_facts::ReviewFactsV1,
        )> = None;
        for case in [
            "valid",
            "equivalent-provider",
            "wrong-genesis",
            "wrong-tip",
            "wrong-parent-block",
            "wrong-tx",
            "unconfirmed",
            "missing-height",
            "future-height",
            "missing-block-hash",
            "missing-outspend",
            "wallet-behind",
            "wallet-ahead",
            "parent-missing",
            "prevout-mismatch",
            "spent",
            "indexer-lag",
            "wrong-ord-value",
            "wrong-asset-location",
            "tip-changed",
        ] {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            if case == "prevout-mismatch" {
                let mut psbt = decode(&entry.psbt);
                psbt.inputs[0].non_witness_utxo = None;
                psbt.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(20_001);
                entry.psbt = encode(&psbt);
            }
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
            let outpoint = OutPoint::new(foreign.compute_txid(), 0);
            let id = format!("{}i0", "ab".repeat(32));
            server
                .mock("GET", "/blocks/tip/height")
                .with_body(if case == "wallet-behind" {
                    "103"
                } else if case == "wallet-ahead" {
                    "99"
                } else {
                    "100"
                })
                .create_async()
                .await;
            server
                .mock("GET", "/blockheight")
                .with_body(if case == "indexer-lag" { "99" } else { "100" })
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/0")
                .with_body(if case == "wrong-genesis" {
                    "00".repeat(32)
                } else {
                    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                        .block_hash()
                        .to_string()
                })
                .create_async()
                .await;
            if case == "tip-changed" {
                server
                    .mock("GET", "/block-height/100")
                    .with_body("00".repeat(32))
                    .expect(3)
                    .create_async()
                    .await;
                server
                    .mock("GET", "/block-height/100")
                    .with_body("11".repeat(32))
                    .create_async()
                    .await;
            } else {
                server
                    .mock("GET", "/block-height/100")
                    .with_body(if case == "wrong-tip" {
                        "11".repeat(32)
                    } else {
                        "00".repeat(32)
                    })
                    .create_async()
                    .await;
            }
            let mut raw = foreign.clone();
            if case == "wrong-tx" {
                raw.output[0].value = Amount::from_sat(1);
            }
            server
                .mock(
                    "GET",
                    format!("/tx/{}/raw", foreign.compute_txid()).as_str(),
                )
                .with_status(if case == "parent-missing" { 404 } else { 200 })
                .with_body(bitcoin::consensus::serialize(&raw))
                .create_async()
                .await;
            server.mock("GET",format!("/tx/{}/status",foreign.compute_txid()).as_str()).with_body(serde_json::json!({"confirmed":case!="unconfirmed","block_height":if case=="missing-height" {serde_json::Value::Null}else{serde_json::json!(if case=="future-height" {101}else{100})},"block_hash":if case=="missing-block-hash" {serde_json::Value::Null}else{serde_json::json!(if case=="wrong-parent-block" {"11".repeat(32)} else {"00".repeat(32)})},"block_time":1}).to_string()).create_async().await;
            server
                .mock(
                    "GET",
                    format!("/tx/{}/outspend/0", foreign.compute_txid()).as_str(),
                )
                .with_status(if case == "missing-outspend" { 404 } else { 200 })
                .with_body(serde_json::json!({"spent":case=="spent"}).to_string())
                .create_async()
                .await;
            server.mock("POST","/outputs").with_body(serde_json::json!([{"indexed":true,"outpoint":outpoint.to_string(),"transaction":outpoint.txid.to_string(),"value":if case=="wrong-ord-value" {1}else {20_000},"sat_ranges":[[10,20010]],"address":bitcoin::Address::from_script(&foreign.output[0].script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),"inscriptions":[id],"runes":{}}]).to_string()).create_async().await;
            server.mock("GET",format!("/inscription/{id}").as_str()).with_body(serde_json::json!({"id":id,"number":1,"satpoint":format!("{}:{}:0",outpoint.txid,i32::from(case=="wrong-asset-location")),"content_type":"image/png","value":20_000}).to_string()).create_async().await;
            if case == "unconfirmed" {
                for input in &foreign.input {
                    server
                        .mock(
                            "GET",
                            format!("/tx/{}/status", input.previous_output.txid).as_str(),
                        )
                        .with_status(404)
                        .create_async()
                        .await;
                    server
                        .mock(
                            "GET",
                            format!("/tx/{}/raw", input.previous_output.txid).as_str(),
                        )
                        .with_status(404)
                        .create_async()
                        .await;
                }
            }
            let result = capture
                .resolve(
                    &crate::ordinals::OrdClient::new(server.url()),
                    &server.url(),
                )
                .await;
            if case == "valid" || case == "equivalent-provider" {
                let review = wallet.apply_generic_psbt_review(result.unwrap()).unwrap();
                assert!(review.analysis.inscription_destinations.contains_key(&id));
                let request = PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry],
                };
                let facts = wallet
                    .preflight_psbt_batch_plan(&request)
                    .unwrap()
                    .entries
                    .remove(0)
                    .review_facts;
                let financial = serde_json::to_value(&review.analysis).unwrap();
                if let Some((first_url, first_financial, first_facts)) = &equivalent_provider {
                    assert_ne!(
                        first_url,
                        &server.url(),
                        "actual independent mock provider ports"
                    );
                    assert_eq!(
                        first_financial, &financial,
                        "equivalent observed financial facts"
                    );
                    assert_eq!(
                        first_facts, &facts,
                        "equivalent eligibility and presentation"
                    );
                } else {
                    equivalent_provider = Some((server.url(), financial, facts));
                }
            } else if case == "unconfirmed" {
                // Missing ancestry no longer fabricates an asset result. The
                // narrow wallet-bound path still refuses this partial own scope.
                let candidate = result.expect("missing ancestor offers a bounded review candidate");
                assert!(candidate.limited);
                assert!(wallet.apply_generic_psbt_review(candidate).is_err());
                assert!(wallet.generic_reviews.is_empty());
            } else {
                if case == "tip-changed" {
                    assert!(
                        matches!(&result,Err(error) if crate::review_facts::parse_review_blocked_error(error).is_some_and(|v|v.code==crate::review_facts::ReviewBlockedCodeV1::ReviewStale)),
                        "{case}: wrong rejection stage"
                    );
                }
                let error = result.err().expect("failure expected");
                let reason =
                    crate::review_facts::parse_review_blocked_error(&error).expect("typed blocker");
                let code = match case {
                    "wrong-genesis" | "wrong-tip" | "wrong-parent-block" => "REVIEW_CHAIN_MISMATCH",
                    "wrong-tx" => "REVIEW_PARENT_IDENTITY_MISMATCH",
                    "missing-height" | "missing-block-hash" | "missing-outspend" => {
                        "REVIEW_STATUS_UNAVAILABLE"
                    }
                    "future-height" | "parent-missing" => "REVIEW_EVIDENCE_INCONSISTENT",
                    "wallet-behind" | "wallet-ahead" | "tip-changed" => "REVIEW_STALE",
                    // The unresolved ancestor behind this synthetic unconfirmed transaction is absent.
                    "unconfirmed" => "REVIEW_PARENT_UNAVAILABLE",
                    "prevout-mismatch" => "REVIEW_PREVOUT_MISMATCH",
                    "spent" => "REVIEW_OUTPOINT_SPENT",
                    "indexer-lag" => "REVIEW_INDEXER_STALE",
                    "wrong-ord-value" | "wrong-asset-location" => {
                        "REVIEW_ASSET_IDENTITY_UNVERIFIED"
                    }
                    _ => unreachable!(),
                };
                assert_eq!(reason.code.upstream_code(), code, "{case}");
                assert_eq!(
                    reason.ownership,
                    crate::review_facts::ReviewInputOwnershipV1::Unknown
                );
                assert!(!error.contains(&outpoint.to_string()));
                assert!(!error.contains(&server.url()));
                assert!(wallet.generic_reviews.is_empty());
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn configured_backend_resolution_authenticates_foreign_tx_status_value_and_asset_identity(
    ) {
        for case in [
            "valid",
            "wrong-tx",
            "wrong-status",
            "spent",
            "wrong-ord-value",
            "wrong-asset-location",
            "indexer-lag",
        ] {
            let (mut wallet, entry, foreign) = fixture(AddressScheme::Dual, 1);
            let capture = wallet.capture_purchase_review(&entry).unwrap();
            let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
            let outpoint = OutPoint::new(foreign.compute_txid(), 0);
            let id = entry.purchase.as_ref().unwrap().inscription_ids[0].clone();
            server
                .mock("GET", "/blocks/tip/height")
                .with_body("100")
                .create_async()
                .await;
            server
                .mock("GET", "/blockheight")
                .with_body(if case == "indexer-lag" { "99" } else { "100" })
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/0")
                .with_body(
                    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                        .block_hash()
                        .to_string(),
                )
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/100")
                .with_body("00".repeat(32))
                .create_async()
                .await;
            let mut raw = foreign.clone();
            if case == "wrong-tx" {
                raw.output[0].value = Amount::from_sat(1);
            }
            server
                .mock(
                    "GET",
                    format!("/tx/{}/raw", foreign.compute_txid()).as_str(),
                )
                .with_body(bitcoin::consensus::serialize(&raw))
                .create_async()
                .await;
            server.mock("GET",format!("/tx/{}/status",foreign.compute_txid()).as_str()).with_body(serde_json::json!({"confirmed":case!="wrong-status","block_height":100,"block_hash":"00".repeat(32),"block_time":1}).to_string()).create_async().await;
            server
                .mock(
                    "GET",
                    format!("/tx/{}/outspend/0", foreign.compute_txid()).as_str(),
                )
                .with_body(serde_json::json!({"spent":case=="spent"}).to_string())
                .create_async()
                .await;
            server.mock("POST","/outputs").with_body(serde_json::json!([{"indexed":true,"outpoint":outpoint.to_string(),"transaction":outpoint.txid.to_string(),"value":if case=="wrong-ord-value" {1}else {20_000},"sat_ranges":[[10,20010]],"address":bitcoin::Address::from_script(&foreign.output[0].script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),"inscriptions":[id],"runes":{}}]).to_string()).create_async().await;
            server.mock("GET",format!("/inscription/{id}").as_str()).with_body(serde_json::json!({"id":id,"number":1,"satpoint":format!("{}:{}:0",outpoint.txid,i32::from(case=="wrong-asset-location")),"content_type":"image/png","value":20_000}).to_string()).create_async().await;
            let result = capture
                .resolve(
                    &crate::ordinals::OrdClient::new(server.url()),
                    &server.url(),
                )
                .await;
            if case == "valid" {
                let review = wallet.apply_purchase_review(result.unwrap()).unwrap();
                assert_eq!(review.action.item_count, 1);
            } else {
                assert!(result.is_err(), "{case}");
                assert!(wallet.purchase_reviews.is_empty());
            }
        }
    }

    // ---------------------------------------------------------------------
    // Review gallery export. Runs the actual Core capture/resolve/apply,
    // analysis and preflight paths for synthetic public fixtures, and records
    // whatever Core decides (ready, typed blocker or refusal). No live data.
    // ---------------------------------------------------------------------
    mod review_gallery_export {
        use super::*;
        use crate::builder::{PaymentAddressType, SignOptions};
        use crate::tests::scoped_signing::setup_versioned;
        use bitcoin::psbt::Psbt;
        use bitcoin::{OutPoint, ScriptBuf};

        const OWN_INSCRIPTION: &str =
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdi0";

        fn resign_foreign(psbt: &mut Psbt, foreign: &Transaction) {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let key = bitcoin::secp256k1::Keypair::from_secret_key(
                &secp,
                &bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
            );
            use bitcoin::key::TapTweak;
            let mode = psbt.inputs[0]
                .sighash_type
                .map_or(131, bitcoin::psbt::PsbtSighashType::to_u32);
            let tap = bitcoin::TapSighashType::from_consensus_u8(mode as u8).unwrap();
            let all = psbt
                .inputs
                .iter()
                .map(|input| input.witness_utxo.clone().unwrap())
                .collect::<Vec<_>>();
            let hash = bitcoin::sighash::SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &if mode & 0x80 != 0 {
                        bitcoin::sighash::Prevouts::One(0, foreign.output[0].clone())
                    } else {
                        bitcoin::sighash::Prevouts::All(&all)
                    },
                    tap,
                )
                .unwrap();
            psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
                signature: secp.sign_schnorr_no_aux_rand(
                    &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                    &key.tap_tweak(&secp, None).to_keypair(),
                ),
                sighash_type: tap,
            });
        }

        /// The purchase fixture with a chosen payment type and an output edit.
        fn buy_fixture(
            scheme: AddressScheme,
            payment: PaymentAddressType,
            count: u32,
            edit: impl FnOnce(&mut Psbt, &ZincWallet),
        ) -> (ZincWallet, PsbtSigningEntryV1, Transaction) {
            let (mut wallet, mut psbt, foreign) =
                setup_versioned(scheme, payment, bitcoin::transaction::Version::TWO, 1_000);
            ready_utxos(&mut wallet);
            let receive = wallet.peek_taproot_address(0).script_pubkey();
            let change = psbt.unsigned_tx.output[0].script_pubkey.clone();
            psbt.unsigned_tx.output = vec![
                TxOut {
                    value: Amount::from_sat(20_000),
                    script_pubkey: receive,
                },
                TxOut {
                    value: Amount::from_sat(19_000),
                    script_pubkey: foreign.output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(20_000),
                    script_pubkey: change,
                },
            ];
            psbt.outputs = vec![Default::default(); 3];
            edit(&mut psbt, &wallet);
            psbt.outputs = vec![Default::default(); psbt.unsigned_tx.output.len()];
            resign_foreign(&mut psbt, &foreign);
            psbt.inputs[0].non_witness_utxo = None;
            let mut entry = batch_entry("purchase", &psbt, 1, false);
            entry.options.sign_inputs = Some(vec![1, 2]);
            entry.purchase = Some(PurchaseDeclarationV1 {
                inscription_ids: (0..count)
                    .map(|i| format!("{}i{i}", "ab".repeat(32)))
                    .collect(),
                review_id: None,
            });
            (wallet, entry, foreign)
        }

        /// The number the stand-in indexer reports for a fixture inscription.
        fn inscription_number(id: &str) -> i64 {
            if id == OWN_INSCRIPTION {
                return 81_234;
            }
            70_000
                + id.rsplit('i')
                    .next()
                    .and_then(|n| n.parse::<i64>().ok())
                    .unwrap_or(0)
        }

        /// The content type the stand-in indexer reports: a few non-image
        /// inscriptions so hosts exercise their type labels.
        fn inscription_content_type(id: &str) -> &'static str {
            if id.ends_with("i1") && id != OWN_INSCRIPTION {
                "text/html;charset=utf-8"
            } else if id.ends_with("i2") {
                "text/plain;charset=utf-8"
            } else {
                "image/png"
            }
        }

        /// A seller's coin: one output to a key the seller controls.
        fn seller_parent(
            tag: u8,
            value: u64,
            secret: u8,
        ) -> (Transaction, bitcoin::secp256k1::Keypair) {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let key = bitcoin::secp256k1::Keypair::from_secret_key(
                &secp,
                &bitcoin::secp256k1::SecretKey::from_slice(&[secret; 32]).unwrap(),
            );
            let script = ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None);
            let tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([tag; 32]), 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: script,
                }],
            };
            (tx, key)
        }

        /// The seller pre-signs SINGLE|ANYONECANPAY over its paired output.
        fn sign_seller(psbt: &mut Psbt, index: usize, key: &bitcoin::secp256k1::Keypair) {
            use bitcoin::key::TapTweak;
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let prev = psbt.inputs[index].witness_utxo.clone().unwrap();
            let hash = bitcoin::sighash::SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(
                    index,
                    &bitcoin::sighash::Prevouts::One(index, prev),
                    bitcoin::TapSighashType::SinglePlusAnyoneCanPay,
                )
                .unwrap();
            psbt.inputs[index].tap_key_sig = Some(bitcoin::taproot::Signature {
                signature: secp.sign_schnorr_no_aux_rand(
                    &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                    &key.tap_tweak(&secp, None).to_keypair(),
                ),
                sighash_type: bitcoin::TapSighashType::SinglePlusAnyoneCanPay,
            });
            psbt.inputs[index].sighash_type =
                Some(bitcoin::TapSighashType::SinglePlusAnyoneCanPay.into());
        }

        /// The deterministic fixture wallet funded with confirmed payment coins
        /// of the given values, ready for marketplace-shaped PSBTs.
        fn funded_wallet(values: &[u64]) -> (ZincWallet, Vec<Transaction>) {
            use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
            let mut wallet = crate::builder::WalletBuilder::from_seed(
                bitcoin::Network::Regtest,
                crate::builder::Seed64::from_array([42; 64]),
            )
            .with_scheme(AddressScheme::Dual)
            .with_payment_address_type(PaymentAddressType::NativeSegwit)
            .build()
            .unwrap();
            let script = wallet.peek_payment_address(0).unwrap().script_pubkey();
            let branch = wallet.payment_wallet.as_mut().unwrap();
            let coins: Vec<Transaction> = values
                .iter()
                .enumerate()
                .map(|(k, value)| Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input: vec![bitcoin::TxIn {
                        previous_output: OutPoint::new(
                            bitcoin::Txid::from_byte_array([90 + k as u8; 32]),
                            0,
                        ),
                        ..Default::default()
                    }],
                    output: vec![TxOut {
                        value: Amount::from_sat(*value),
                        script_pubkey: script.clone(),
                    }],
                })
                .collect();
            let mut graph = TxGraph::<ConfirmationBlockTime>::default();
            for tx in &coins {
                let _ = graph.insert_tx(tx.clone());
                let _ = graph.insert_anchor(
                    tx.compute_txid(),
                    ConfirmationBlockTime {
                        block_id: BlockId {
                            height: 100,
                            hash: bitcoin::BlockHash::all_zeros(),
                        },
                        confirmation_time: 1000,
                    },
                );
            }
            branch
                .apply_update(bdk_wallet::Update {
                    tx_update: graph.into(),
                    chain: Default::default(),
                    last_active_indices: [(bdk_wallet::KeychainKind::External, 0)]
                        .into_iter()
                        .collect(),
                })
                .unwrap();
            ready_utxos(&mut wallet);
            (wallet, coins)
        }

        fn spend(tx: &Transaction) -> (bitcoin::TxIn, bitcoin::psbt::Input) {
            (
                bitcoin::TxIn {
                    previous_output: OutPoint::new(tx.compute_txid(), 0),
                    ..Default::default()
                },
                bitcoin::psbt::Input {
                    witness_utxo: Some(tx.output[0].clone()),
                    non_witness_utxo: Some(tx.clone()),
                    ..Default::default()
                },
            )
        }

        /// Assembles a PSBT; `sellers` are (input index, key) pairs to pre-sign.
        fn assemble(
            parts: Vec<(bitcoin::TxIn, bitcoin::psbt::Input)>,
            outputs: Vec<TxOut>,
            sellers: &[(usize, &bitcoin::secp256k1::Keypair)],
        ) -> Psbt {
            let (inputs, records): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
            let mut psbt = Psbt::from_unsigned_tx(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: inputs,
                output: outputs,
            })
            .unwrap();
            psbt.inputs = records;
            for (index, key) in sellers {
                psbt.inputs[*index].non_witness_utxo = None;
                sign_seller(&mut psbt, *index, key);
            }
            psbt
        }

        const PADDING: u64 = 600;

        /// The common padded marketplace layout: n+1 small wallet coins merge
        /// into output 0 so each seller's inscription lands at offset 0 of
        /// buyer output k; seller k's input pairs with its payment output
        /// (SINGLE|ANYONECANPAY), and the buyer recreates two padding coins.
        fn multi_seller_buy(
            postages: &[u64],
            price: u64,
        ) -> (
            ZincWallet,
            PsbtSigningEntryV1,
            Vec<Transaction>,
            Vec<String>,
        ) {
            let n = postages.len();
            let pay = 100_000;
            let mut values = vec![PADDING; n + 1];
            values.push(pay);
            let (wallet, coins) = funded_wallet(&values);
            let receive = wallet.peek_taproot_address(0).script_pubkey();
            let payment = coins[0].output[0].script_pubkey.clone();
            let sellers: Vec<_> = postages
                .iter()
                .enumerate()
                .map(|(k, value)| seller_parent(60 + k as u8, *value, 1 + k as u8))
                .collect();
            let mut parts: Vec<_> = coins[..=n].iter().map(spend).collect();
            parts.extend(sellers.iter().map(|(tx, _)| spend(tx)));
            parts.push(spend(&coins[n + 1]));
            let mut outputs = vec![TxOut {
                value: Amount::from_sat(PADDING * (n as u64 + 1)),
                script_pubkey: payment.clone(),
            }];
            outputs.extend(postages.iter().map(|value| TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: receive.clone(),
            }));
            // Each seller receives the price plus the postage it gave up.
            outputs.extend(sellers.iter().map(|(tx, _)| TxOut {
                value: tx.output[0].value + Amount::from_sat(price),
                script_pubkey: tx.output[0].script_pubkey.clone(),
            }));
            outputs.extend([PADDING, PADDING].map(|value| TxOut {
                value: Amount::from_sat(value),
                script_pubkey: payment.clone(),
            }));
            let fee = 1_000;
            let spent: u64 = outputs
                .iter()
                .map(|output| output.value.to_sat())
                .sum::<u64>()
                + fee;
            let funded: u64 = values.iter().sum::<u64>() + postages.iter().sum::<u64>();
            outputs.push(TxOut {
                value: Amount::from_sat(funded - spent),
                script_pubkey: payment,
            });
            let keys: Vec<_> = sellers
                .iter()
                .enumerate()
                .map(|(k, (_, key))| (n + 1 + k, key))
                .collect();
            let psbt = assemble(parts, outputs, &keys);
            let ids: Vec<String> = (0..n)
                .map(|k| format!("{}i{}", "ab".repeat(32), 3 + k))
                .collect();
            let mut entry = batch_entry("purchase", &psbt, 0, false);
            entry.options.sign_inputs = Some((0..=n).chain([2 * n + 1]).collect());
            entry.purchase = Some(PurchaseDeclarationV1 {
                inscription_ids: ids.clone(),
                review_id: None,
            });
            (
                wallet,
                entry,
                sellers.into_iter().map(|(tx, _)| tx).collect(),
                ids,
            )
        }

        /// Rune listings filled by the buyer: seller k's input pairs with its
        /// payment output; one runestone sends every listed rune to the
        /// buyer's Taproot output.
        fn rune_buy(
            listings: &[Vec<(&str, &str, u128)>],
            price: u64,
        ) -> (ZincWallet, PsbtSigningEntryV1, Vec<Transaction>) {
            rune_buy_to(listings, price, None)
        }

        /// `rune_buy` with every edict sent to `edict_output` instead of the
        /// buyer's Taproot output.
        fn rune_buy_to(
            listings: &[Vec<(&str, &str, u128)>],
            price: u64,
            edict_output: Option<u32>,
        ) -> (ZincWallet, PsbtSigningEntryV1, Vec<Transaction>) {
            let n = listings.len();
            let (wallet, coins) = funded_wallet(&[100_000]);
            let receive = wallet.peek_taproot_address(0).script_pubkey();
            let payment = coins[0].output[0].script_pubkey.clone();
            let sellers: Vec<_> = (0..n)
                .map(|k| seller_parent(70 + k as u8, 546, 3 + k as u8))
                .collect();
            let receive_index = n as u32 + 1;
            let edicts = listings
                .iter()
                .flatten()
                .map(|(rune_id, _, _)| {
                    let (block, tx) = rune_id.split_once(':').unwrap();
                    ordinals::Edict {
                        id: ordinals::RuneId {
                            block: block.parse().unwrap(),
                            tx: tx.parse().unwrap(),
                        },
                        amount: 0,
                        output: edict_output.unwrap_or(receive_index),
                    }
                })
                .collect();
            let mut outputs: Vec<TxOut> = sellers
                .iter()
                .map(|(tx, _)| TxOut {
                    value: tx.output[0].value + Amount::from_sat(price),
                    script_pubkey: tx.output[0].script_pubkey.clone(),
                })
                .collect();
            outputs.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ordinals::Runestone {
                    edicts,
                    ..Default::default()
                }
                .encipher(),
            });
            outputs.push(TxOut {
                value: Amount::from_sat(546),
                script_pubkey: receive,
            });
            let fee = 1_000;
            let spent = price * n as u64 + 546 + fee;
            outputs.push(TxOut {
                value: Amount::from_sat(100_000 - spent),
                script_pubkey: payment,
            });
            let mut parts: Vec<_> = sellers.iter().map(|(tx, _)| spend(tx)).collect();
            parts.push(spend(&coins[0]));
            let keys: Vec<_> = sellers
                .iter()
                .enumerate()
                .map(|(k, (_, key))| (k, key))
                .collect();
            let psbt = assemble(parts, outputs, &keys);
            let mut entry = batch_entry("rune-buy", &psbt, 0, false);
            entry.options.sign_inputs = Some(vec![n]);
            (
                wallet,
                entry,
                sellers.into_iter().map(|(tx, _)| tx).collect(),
            )
        }

        /// Resolves a `rune_buy` through the generic foreign-input review, with
        /// the indexer reporting each listed rune's holdings and display info.
        fn review_rune_buy(
            wallet: &mut ZincWallet,
            entry: &PsbtSigningEntryV1,
            parents: &[Transaction],
            listings: &[Vec<(&str, &str, u128)>],
        ) -> Result<GenericPsbtReviewV1, String> {
            let capture = wallet.capture_generic_psbt_review(entry)?;
            let mut assets = ResolvedAssets::default();
            for (parent, runes) in parents.iter().zip(listings) {
                let outpoint = OutPoint::new(parent.compute_txid(), 0);
                assets.protected_outpoints.insert(outpoint);
                assets.outpoint_runes.insert(
                    outpoint,
                    runes
                        .iter()
                        .map(|(rune_id, _, amount)| (rune_id.to_string(), *amount))
                        .collect(),
                );
                for (rune_id, name, _) in runes {
                    assets.rune_infos.insert(rune_id.to_string(), serde_json::from_value::<crate::ordinals::types::RuneInfo>(
                        serde_json::json!({"id": rune_id, "spacedRune": name, "divisibility": 2, "symbol": "R"})).unwrap());
                }
            }
            wallet.apply_generic_psbt_review(ResolvedPurchaseReview {
                limited: false,
                confirmations: BTreeMap::new(),
                unconfirmed: None,
                capture,
                foreign_transactions: parents
                    .iter()
                    .map(|tx| (tx.compute_txid(), tx.clone()))
                    .collect(),
                foreign_assets: assets,
                observed_at: wasm_now_secs(),
                sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
            })
        }

        fn foreign_assets(foreign: &Transaction, ids: &[(String, u64)]) -> ResolvedAssets {
            let mut assets = ResolvedAssets::default();
            let outpoint = OutPoint::new(foreign.compute_txid(), 0);
            for (id, offset) in ids {
                assets.inscriptions.push(Inscription {
                    id: id.clone(),
                    number: inscription_number(id),
                    satpoint: Satpoint {
                        outpoint,
                        offset: *offset,
                    },
                    content_type: Some(inscription_content_type(id).into()),
                    value: Some(20_000),
                    content_length: None,
                    timestamp: None,
                });
            }
            if !ids.is_empty() {
                assets.protected_outpoints.insert(outpoint);
            }
            assets
        }

        fn resolved_with(
            capture: PurchaseReviewCapture,
            foreign: Transaction,
            assets: ResolvedAssets,
        ) -> ResolvedPurchaseReview {
            ResolvedPurchaseReview {
                limited: false,
                confirmations: BTreeMap::new(),
                unconfirmed: None,
                capture,
                foreign_transactions: [(foreign.compute_txid(), foreign)].into_iter().collect(),
                foreign_assets: assets,
                observed_at: wasm_now_secs(),
                sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
            }
        }

        fn wallet_json(wallet: &ZincWallet) -> serde_json::Value {
            serde_json::json!({
                "taproot": wallet.peek_taproot_address(0).to_string(),
                "payment": wallet.peek_payment_address(0).map(|address| address.to_string()),
            })
        }

        /// Exactly the host's assembly: Core analyses plus the preflight plan.
        fn prepared(
            wallet: &mut ZincWallet,
            entries: Vec<PsbtSigningEntryV1>,
            analyses: Vec<serde_json::Value>,
        ) -> Result<serde_json::Value, String> {
            let mut request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries,
            };
            let plan = wallet.preflight_psbt_batch_plan(&request)?;
            request.review = Some(plan.review_binding());
            Ok(serde_json::json!({"request": request, "analyses": analyses, "plan": plan}))
        }

        fn purchase_row(
            wallet: &mut ZincWallet,
            mut entry: PsbtSigningEntryV1,
            foreign: Transaction,
            ids: &[(String, u64)],
        ) -> Result<serde_json::Value, String> {
            let capture = wallet.capture_purchase_review(&entry)?;
            let review = wallet.apply_purchase_review(resolved_with(
                capture,
                foreign,
                foreign_assets_for(ids),
            ))?;
            entry.purchase.as_mut().unwrap().review_id = Some(review.action.review_id.clone());
            let mut analysis = serde_json::to_value(review.analysis).unwrap();
            analysis["action_semantics"] = serde_json::to_value(review.action).unwrap();
            prepared(wallet, vec![entry], vec![analysis])
        }
        // The purchase resolver binds assets to the foreign parent captured above.
        thread_local! {
            static FOREIGN: std::cell::RefCell<Option<Transaction>> = const { std::cell::RefCell::new(None) };
        }
        fn foreign_assets_for(ids: &[(String, u64)]) -> ResolvedAssets {
            FOREIGN.with(|foreign| foreign_assets(foreign.borrow().as_ref().unwrap(), ids))
        }

        fn generic_row(
            wallet: &mut ZincWallet,
            mut entry: PsbtSigningEntryV1,
            foreign: Transaction,
            ids: &[(String, u64)],
        ) -> Result<serde_json::Value, String> {
            entry.purchase = None;
            let capture = wallet.capture_generic_psbt_review(&entry)?;
            let assets = foreign_assets(&foreign, ids);
            let review =
                wallet.apply_generic_psbt_review(resolved_with(capture, foreign, assets))?;
            let mut analysis = serde_json::to_value(&review.analysis).unwrap();
            let mut facts = serde_json::to_value(review).unwrap();
            facts.as_object_mut().unwrap().remove("analysis");
            analysis["foreign_facts"] = facts;
            prepared(wallet, vec![entry], vec![analysis])
        }

        struct OwnWallet {
            wallet: ZincWallet,
            first: (OutPoint, TxOut),
            second: (OutPoint, TxOut),
        }

        /// A Taproot-only wallet with two 20,000 sat coins and verified assets.
        fn own_wallet(
            first_inscription: bool,
            second_rare: Option<(u64, &str)>,
            second_runes: bool,
        ) -> OwnWallet {
            let runes: &[(bool, &str, &str, u128)] = if second_runes {
                &[(false, "840000:3", "ZINC•TEST•RUNE", 125_000)]
            } else {
                &[]
            };
            own_wallet_with(first_inscription, second_rare, runes)
        }

        /// `runes` are (on the first coin, id, name, amount) holdings.
        fn own_wallet_with(
            first_inscription: bool,
            second_rare: Option<(u64, &str)>,
            runes: &[(bool, &str, &str, u128)],
        ) -> OwnWallet {
            let (mut wallet, psbt, _) = setup_versioned(
                AddressScheme::Unified,
                PaymentAddressType::NativeSegwit,
                bitcoin::transaction::Version::TWO,
                1_000,
            );
            ready_utxos(&mut wallet);
            let coin = |index: usize| {
                (
                    psbt.unsigned_tx.input[index].previous_output,
                    psbt.inputs[index].witness_utxo.clone().unwrap(),
                )
            };
            let (first, second) = (coin(1), coin(2));
            let mut inscriptions = Vec::new();
            let mut protected = std::collections::HashSet::new();
            if first_inscription {
                inscriptions.push(Inscription {
                    id: OWN_INSCRIPTION.into(),
                    number: inscription_number(OWN_INSCRIPTION),
                    satpoint: Satpoint {
                        outpoint: first.0,
                        offset: 0,
                    },
                    content_type: Some("image/png".into()),
                    value: Some(20_000),
                    content_length: None,
                    timestamp: None,
                });
                protected.insert(first.0);
            }
            let mut rare = std::collections::HashMap::new();
            if let Some((offset, rarity)) = second_rare {
                rare.insert(
                    second.0,
                    crate::ordinals::client::RareSatSummary {
                        count: 1,
                        highest_rarity: rarity.into(),
                        sats: vec![crate::ordinals::client::RareSatLocation {
                            number: 1_250_000_000_000_000,
                            offset,
                            rarity: rarity.into(),
                        }],
                    },
                );
                protected.insert(second.0);
            }
            let mut outpoint_runes = std::collections::HashMap::new();
            let mut rune_infos = std::collections::HashMap::new();
            let mut balances = Vec::new();
            for (on_first, id, name, amount) in runes {
                let coin = if *on_first { first.0 } else { second.0 };
                outpoint_runes
                    .entry(coin)
                    .or_insert_with(Vec::new)
                    .push((id.to_string(), *amount));
                let symbol = name.chars().next().unwrap().to_string();
                rune_infos.insert(id.to_string(), serde_json::from_value::<crate::ordinals::types::RuneInfo>(
                    serde_json::json!({"id":id,"spacedRune":name,"divisibility":2,"symbol":symbol})).unwrap());
                balances.push(crate::ordinals::types::RuneBalance {
                    rune: name.to_string(),
                    amount: amount.to_string(),
                    divisibility: Some(2),
                    symbol: Some(symbol),
                    id: Some(id.to_string()),
                });
                protected.insert(coin);
            }
            let generation = wallet.chain_state_generation();
            wallet
                .apply_complete_verified_ordinals_update_with_rare_sats(
                    inscriptions,
                    protected,
                    balances,
                    rare,
                    outpoint_runes,
                    rune_infos,
                    [first.0, second.0].into_iter().collect(),
                    generation,
                )
                .unwrap();
            OwnWallet {
                wallet,
                first,
                second,
            }
        }

        fn external_taproot() -> ScriptBuf {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let key = bitcoin::secp256k1::Keypair::from_secret_key(
                &secp,
                &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
            );
            ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None)
        }
        fn external_segwit() -> ScriptBuf {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let key = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
            ScriptBuf::new_p2wpkh(
                &bitcoin::CompressedPublicKey(key.public_key(&secp)).wpubkey_hash(),
            )
        }
        fn op_return() -> ScriptBuf {
            bitcoin::script::Builder::new()
                .push_opcode(bitcoin::opcodes::all::OP_RETURN)
                .into_script()
        }

        fn own_entry(
            id: &str,
            own: &OwnWallet,
            coins: &[&(OutPoint, TxOut)],
            outputs: Vec<TxOut>,
            mode: Option<u32>,
        ) -> PsbtSigningEntryV1 {
            let mut psbt = Psbt::from_unsigned_tx(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: coins
                    .iter()
                    .map(|(outpoint, _)| bitcoin::TxIn {
                        previous_output: *outpoint,
                        ..Default::default()
                    })
                    .collect(),
                output: outputs,
            })
            .unwrap();
            for (input, (_, txout)) in psbt.inputs.iter_mut().zip(coins) {
                input.witness_utxo = Some(txout.clone());
                input.sighash_type = mode.map(bitcoin::psbt::PsbtSighashType::from_u32);
            }
            let _ = own;
            let mut entry = batch_entry(id, &psbt, 0, false);
            entry.options = SignOptions {
                signing_addresses: None,
                sign_inputs: Some((0..coins.len()).collect()),
                sighash: None,
                finalize: false,
            };
            entry
        }

        fn own_row(
            own: &mut OwnWallet,
            entries: Vec<PsbtSigningEntryV1>,
        ) -> Result<serde_json::Value, String> {
            let analyses = entries
                .iter()
                .map(|entry| {
                    own.wallet
                        .analyze_psbt(&entry.psbt)
                        .map(|json| serde_json::from_str::<serde_json::Value>(&json).unwrap())
                })
                .collect::<Result<Vec<_>, _>>()?;
            prepared(&mut own.wallet, entries, analyses)
        }

        fn out(value: u64, script: ScriptBuf) -> TxOut {
            TxOut {
                value: Amount::from_sat(value),
                script_pubkey: script,
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        async fn blocked_marker(case: &str) -> (serde_json::Value, serde_json::Value, String) {
            let (mut wallet, mut entry, foreign) = generic_fixture(AddressScheme::Dual);
            entry.purchase = None;
            let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
            let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
            let outpoint = OutPoint::new(foreign.compute_txid(), 0);
            let id = format!("{}i0", "ab".repeat(32));
            server
                .mock("GET", "/blocks/tip/height")
                .with_body("100")
                .create_async()
                .await;
            server
                .mock("GET", "/blockheight")
                .with_body(if case == "indexer-lag" { "99" } else { "100" })
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/0")
                .with_body(
                    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                        .block_hash()
                        .to_string(),
                )
                .create_async()
                .await;
            server
                .mock("GET", "/block-height/100")
                .with_body("00".repeat(32))
                .create_async()
                .await;
            server
                .mock(
                    "GET",
                    format!("/tx/{}/raw", foreign.compute_txid()).as_str(),
                )
                .with_status(if case == "parent-missing" { 404 } else { 200 })
                .with_body(bitcoin::consensus::serialize(&foreign))
                .create_async()
                .await;
            server.mock("GET", format!("/tx/{}/status", foreign.compute_txid()).as_str())
                .with_body(serde_json::json!({"confirmed": case != "unconfirmed", "block_height": 100, "block_hash": "00".repeat(32), "block_time": 1}).to_string())
                .create_async().await;
            server
                .mock(
                    "GET",
                    format!("/tx/{}/outspend/0", foreign.compute_txid()).as_str(),
                )
                .with_body(serde_json::json!({"spent": case == "spent"}).to_string())
                .create_async()
                .await;
            server.mock("POST", "/outputs").with_body(serde_json::json!([{"indexed":true,"outpoint":outpoint.to_string(),"transaction":outpoint.txid.to_string(),"value":20_000,"sat_ranges":[[10,20010]],"address":bitcoin::Address::from_script(&foreign.output[0].script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),"inscriptions":[id],"runes":{}}]).to_string()).create_async().await;
            server.mock("GET", format!("/inscription/{id}").as_str()).with_body(serde_json::json!({"id":id,"number":1,"satpoint":format!("{}:0:0",outpoint.txid),"content_type":"image/png","value":20_000}).to_string()).create_async().await;
            let error = capture
                .resolve(
                    &crate::ordinals::OrdClient::new(server.url()),
                    &server.url(),
                )
                .await
                .err()
                .expect("blocked scenario");
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry],
            };
            (
                serde_json::to_value(&request).unwrap(),
                wallet_json(&wallet),
                error,
            )
        }

        const FIRST_RUNE: (&str, &str, u128) = ("840000:3", "ZINC•TEST•RUNE", 125_000);
        const SECOND_RUNE: (&str, &str, u128) = ("840001:7", "SECOND•TEST•RUNE", 9_000);

        /// A reviewed rune buy with its PSBT, analysis and prepared plan entry.
        fn rune_buy_plan(
            listings: &[Vec<(&str, &str, u128)>],
            edict_output: Option<u32>,
        ) -> Result<
            (
                ZincWallet,
                Psbt,
                AnalysisResult,
                crate::psbt_batch::PsbtEntrySigningPlanV1,
            ),
            String,
        > {
            let (mut wallet, entry, parents) = rune_buy_to(listings, 15_000, edict_output);
            let review = review_rune_buy(&mut wallet, &entry, &parents, listings)?;
            let request = PsbtBatchRequestV1 {
                version: 1,
                review: None,
                entries: vec![entry.clone()],
            };
            let plan = wallet.preflight_psbt_batch_plan(&request)?;
            Ok((
                wallet,
                decode(&entry.psbt),
                review.analysis,
                plan.entries.into_iter().next().unwrap(),
            ))
        }

        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn routine_rune_buy_is_informational_and_names_its_runes() {
            for listings in [
                vec![vec![FIRST_RUNE]],
                vec![vec![FIRST_RUNE], vec![SECOND_RUNE]],
            ] {
                let (_, _, analysis, entry) = rune_buy_plan(&listings, None).unwrap();
                let receive = listings.len() as u32 + 1;
                let facts = &entry.review_facts;
                assert_eq!(facts.level, crate::ordinals::shield::WarningLevel::Safe);
                assert!(facts.informational_only && facts.reasons.is_empty());
                // The rune output's postage comes wholly from the wallet.
                let allocations = facts.incoming_postage_allocations.as_ref().unwrap();
                assert_eq!(
                    allocations.keys().copied().collect::<Vec<_>>(),
                    vec![receive]
                );
                assert_eq!(
                    (
                        allocations[&receive].output_value_sats,
                        allocations[&receive].from_wallet_sats
                    ),
                    (546, 546)
                );
                // Display fields come from the resolver's rune info.
                let received = &analysis.outputs[receive as usize].runes;
                assert_eq!(received.len(), listings.len());
                for (amount, (id, name, units)) in received.iter().zip(listings.iter().flatten()) {
                    assert_eq!(
                        (amount.rune_id.as_str(), amount.amount.as_str()),
                        (*id, units.to_string().as_str())
                    );
                    assert_eq!(amount.name.as_deref(), Some(*name));
                    assert_eq!(
                        (amount.divisibility, amount.symbol.as_deref()),
                        (Some(2), Some("R"))
                    );
                }
                assert!(analysis.inputs[0].runes[0].name.is_some());
            }
        }

        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn rune_buy_routing_runes_elsewhere_is_never_routine() {
            use crate::review_facts::ReviewReasonCodeV1 as R;
            // To the seller's payment output: delivered, but not to this wallet.
            let (_, _, _, entry) = rune_buy_plan(&[vec![FIRST_RUNE]], Some(0)).unwrap();
            assert_eq!(
                entry.review_facts.level,
                crate::ordinals::shield::WarningLevel::Warn
            );
            assert!(entry
                .review_facts
                .reasons
                .iter()
                .any(|r| r.code == R::IncomingAssetsUnverified));
            // To the runestone itself: burned, refused before any plan exists.
            assert!(rune_buy_plan(&[vec![FIRST_RUNE]], Some(1)).is_err());
        }

        #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
        #[cfg_attr(not(target_arch = "wasm32"), test)]
        fn routine_rune_rule_rejects_each_unverified_rune_fact() {
            use crate::ordinals::runes::{RuneAmount, RuneEtchingSummary, RuneMintSummary};
            use crate::ordinals::shield::WarningLevel;
            use crate::review_facts::{derive_review_facts, ReviewReasonCodeV1 as R};
            let (wallet, psbt, analysis, entry) = rune_buy_plan(&[vec![FIRST_RUNE]], None).unwrap();
            let derive =
                |analysis: &AnalysisResult,
                 operations: &[crate::psbt_batch::ResolvedPsbtOperationV1]| {
                    let facts = derive_review_facts(
                        &psbt,
                        analysis,
                        operations,
                        |s| wallet.owns_output_script(s),
                        false,
                    );
                    facts.validate(psbt.inputs.len()).unwrap();
                    // Derivation always names a cause for a caution.
                    assert_eq!(facts.level == WarningLevel::Warn, !facts.reasons.is_empty());
                    facts
                };
            assert!(derive(&analysis, &entry.operations).informational_only);
            type Edit = fn(&mut AnalysisResult);
            let cases: Vec<(&str, Edit, Option<R>)> = vec![
                (
                    "short delivery",
                    |a| a.outputs[2].runes[0].amount = "124999".into(),
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "unknown rune out",
                    |a| a.outputs[2].runes.push(RuneAmount::new("1:1".into(), 5)),
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "seller output",
                    |a| a.outputs[0].runes = std::mem::take(&mut a.outputs[2].runes),
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "op_return output",
                    |a| a.outputs[1].runes = std::mem::take(&mut a.outputs[2].runes),
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "zero units",
                    |a| {
                        a.inputs[0].runes[0].amount = "0".into();
                        a.outputs[2].runes[0].amount = "0".into();
                    },
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "no runestone",
                    |a| a.rune_actions.as_mut().unwrap().has_runestone = false,
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "protocol default",
                    |a| {
                        a.rune_actions
                            .as_mut()
                            .unwrap()
                            .default_transfer_without_runestone = true;
                    },
                    Some(R::IncomingAssetsUnverified),
                ),
                (
                    "mint",
                    |a| {
                        a.rune_actions.as_mut().unwrap().mint = Some(RuneMintSummary {
                            rune_id: "840000:3".into(),
                            amount: Some("1".into()),
                        });
                    },
                    Some(R::AssetCreation),
                ),
                (
                    "etching",
                    |a| {
                        a.rune_actions.as_mut().unwrap().etching =
                            Some(RuneEtchingSummary::default());
                    },
                    Some(R::AssetCreation),
                ),
                (
                    "wallet runes",
                    |a| {
                        a.inputs[1].runes = vec![RuneAmount::new("840000:3".into(), 1)];
                        a.outputs[2].runes[0].amount = "125001".into();
                    },
                    Some(R::WalletAssetsMove),
                ),
                (
                    "unverified assets",
                    |a| a.assets_verified = false,
                    Some(R::AssetsUnverified),
                ),
                (
                    "unknown values",
                    |a| a.sat_flow_reliable = false,
                    Some(R::SatFlowUnreliable),
                ),
                (
                    "missing input",
                    |a| {
                        a.inputs.pop();
                    },
                    Some(R::StructureInconsistent),
                ),
                (
                    "cenotaph",
                    |a| a.rune_actions.as_mut().unwrap().is_cenotaph = true,
                    None,
                ),
            ];
            for (case, edit, reason) in cases {
                let mut changed = analysis.clone();
                edit(&mut changed);
                let facts = derive(&changed, &entry.operations);
                match reason {
                    Some(code) => {
                        assert_eq!(facts.level, WarningLevel::Warn, "{case}");
                        assert!(!facts.informational_only, "{case}");
                        assert!(
                            facts.reasons.iter().any(|r| r.code == code),
                            "{case}: {:?}",
                            facts.reasons
                        );
                    }
                    None => assert_eq!(facts.level, WarningLevel::Danger, "{case}"),
                }
            }
            let facts = derive(&analysis, &[]);
            assert!(facts
                .reasons
                .iter()
                .any(|r| r.code == R::NoWalletSignatures));
            let mut partial = entry.operations.clone();
            partial[0].sighash = 0x83;
            assert!(derive(&analysis, &partial)
                .reasons
                .iter()
                .any(|r| r.code == R::PartialCommitment));
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[tokio::test]
        #[ignore = "Explicit review gallery export; fresh output path required"]
        async fn export_review_gallery_scenarios() {
            let output =
                std::env::var("ZINC_REVIEW_GALLERY_OUTPUT").expect("fresh output path required");
            let mut rows: Vec<serde_json::Value> = Vec::new();
            let mut push = |id: &str,
                            group: &str,
                            title: &str,
                            wallet: serde_json::Value,
                            result: Result<serde_json::Value, String>,
                            request: Option<serde_json::Value>| {
                let row = match result {
                    Ok(prepared) => {
                        serde_json::json!({"id": id, "group": group, "title": title, "wallet": wallet, "outcome": "ready", "prepared": prepared})
                    }
                    Err(error) => {
                        serde_json::json!({"id": id, "group": group, "title": title, "wallet": wallet, "outcome": if error.starts_with("REVIEW_BLOCKED_V1:") {"blocked"} else {"refused"}, "error": error, "request": request})
                    }
                };
                eprintln!("{id}: {}", row["outcome"]);
                rows.push(row);
            };
            let ab = |i: u32| format!("{}i{i}", "ab".repeat(32));

            // Purchases with the declared-purchase resolver.
            for (id, title, scheme, payment) in [
                (
                    "buy-taproot",
                    "Buy one inscription · Taproot-only wallet",
                    AddressScheme::Unified,
                    PaymentAddressType::NativeSegwit,
                ),
                (
                    "buy-native",
                    "Buy one inscription · Native SegWit payments",
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                ),
                (
                    "buy-nested",
                    "Buy one inscription · Nested SegWit payments",
                    AddressScheme::Dual,
                    PaymentAddressType::NestedSegwit,
                ),
            ] {
                // The buyer pays 10,000 sats more to the seller from their change.
                let (mut wallet, entry, foreign) = buy_fixture(scheme, payment, 1, |psbt, _| {
                    psbt.unsigned_tx.output[1].value = Amount::from_sat(29_000);
                    psbt.unsigned_tx.output[2].value = Amount::from_sat(10_000);
                });
                FOREIGN.with(|slot| *slot.borrow_mut() = Some(foreign.clone()));
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = purchase_row(&mut wallet, entry, foreign, &[(ab(0), 0)]);
                push(id, "Buy", title, wallet_info, result, request);
            }
            {
                let (mut wallet, entry, foreign) = buy_fixture(
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                    3,
                    |psbt, _| {
                        psbt.unsigned_tx.output[1].value = Amount::from_sat(29_000);
                        psbt.unsigned_tx.output[2].value = Amount::from_sat(10_000);
                    },
                );
                FOREIGN.with(|slot| *slot.borrow_mut() = Some(foreign.clone()));
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = purchase_row(
                    &mut wallet,
                    entry,
                    foreign,
                    &[(ab(0), 0), (ab(1), 600), (ab(2), 1_200)],
                );
                push(
                    "buy-three",
                    "Buy",
                    "Buy three inscriptions on one UTXO",
                    wallet_info,
                    result,
                    request,
                );
            }
            {
                // Buyer adds 10,000 sats of their own postage to the bought output.
                let (mut wallet, entry, foreign) = buy_fixture(
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                    1,
                    |psbt, _| {
                        psbt.unsigned_tx.output[0].value = Amount::from_sat(30_000);
                        psbt.unsigned_tx.output[2].value = Amount::from_sat(10_000);
                    },
                );
                FOREIGN.with(|slot| *slot.borrow_mut() = Some(foreign.clone()));
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = purchase_row(&mut wallet, entry, foreign, &[(ab(0), 0)]);
                push(
                    "buy-padded",
                    "Buy",
                    "Buy with extra postage from you",
                    wallet_info,
                    result,
                    request,
                );
            }
            {
                // Five inscriptions on one seller UTXO, each delivered to its own output.
                let (mut wallet, entry, foreign) = buy_fixture(
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                    5,
                    |psbt, wallet| {
                        let receive = wallet.peek_taproot_address(0).script_pubkey();
                        let seller = psbt.unsigned_tx.output[1].clone();
                        let change = psbt.unsigned_tx.output[2].clone();
                        let mut outputs: Vec<TxOut> = (0..5)
                            .map(|_| TxOut {
                                value: Amount::from_sat(4_000),
                                script_pubkey: receive.clone(),
                            })
                            .collect();
                        outputs.push(seller);
                        outputs.push(change);
                        psbt.unsigned_tx.output = outputs;
                    },
                );
                FOREIGN.with(|slot| *slot.borrow_mut() = Some(foreign.clone()));
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let ids: Vec<(String, u64)> =
                    (0..5).map(|i| (ab(i), u64::from(i) * 4_000)).collect();
                let result = purchase_row(&mut wallet, entry, foreign, &ids);
                push(
                    "buy-five-outputs",
                    "Buy",
                    "Buy five inscriptions, one output each",
                    wallet_info,
                    result,
                    request,
                );
            }
            {
                // The seller's UTXO carries a second inscription the site did not declare.
                let (mut wallet, entry, foreign) = buy_fixture(
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                    1,
                    |_, _| {},
                );
                FOREIGN.with(|slot| *slot.borrow_mut() = Some(foreign.clone()));
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result =
                    purchase_row(&mut wallet, entry, foreign, &[(ab(0), 0), (ab(9), 5_000)]);
                push(
                    "buy-undeclared",
                    "Buy",
                    "Buy where the UTXO holds an undeclared extra",
                    wallet_info,
                    result,
                    request,
                );
            }

            // Realistic marketplace buys: clean postage, several sellers, runes.
            for (id, title, postages) in [
                (
                    "buy-clean",
                    "Buy one inscription · 10,000 sats postage",
                    vec![10_000u64],
                ),
                (
                    "buy-two-sellers",
                    "Buy two inscriptions from two sellers",
                    vec![10_000, 10_000],
                ),
            ] {
                let (mut wallet, entry, parents, ids) = multi_seller_buy(&postages, 15_000);
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = (|| {
                    let mut entry = entry;
                    let capture = wallet.capture_purchase_review(&entry)?;
                    let mut assets = ResolvedAssets::default();
                    for (parent, inscription) in parents.iter().zip(&ids) {
                        let outpoint = OutPoint::new(parent.compute_txid(), 0);
                        assets.inscriptions.push(Inscription {
                            id: inscription.clone(),
                            number: inscription_number(inscription),
                            satpoint: Satpoint {
                                outpoint,
                                offset: 0,
                            },
                            content_type: Some(inscription_content_type(inscription).into()),
                            value: Some(parent.output[0].value.to_sat()),
                            content_length: None,
                            timestamp: None,
                        });
                        assets.protected_outpoints.insert(outpoint);
                    }
                    let review = wallet.apply_purchase_review(ResolvedPurchaseReview {
                        limited: false,
                        confirmations: BTreeMap::new(),
                        unconfirmed: None,
                        capture,
                        foreign_transactions: parents
                            .iter()
                            .map(|tx| (tx.compute_txid(), tx.clone()))
                            .collect(),
                        foreign_assets: assets,
                        observed_at: wasm_now_secs(),
                        sources_sha256: sources_hash("https://ord.test", "https://chain.test"),
                    })?;
                    entry.purchase.as_mut().unwrap().review_id =
                        Some(review.action.review_id.clone());
                    let mut analysis = serde_json::to_value(review.analysis).unwrap();
                    analysis["action_semantics"] = serde_json::to_value(review.action).unwrap();
                    prepared(&mut wallet, vec![entry], vec![analysis])
                })();
                push(id, "Buy", title, wallet_info, result, request);
            }
            for (id, title, listings) in [
                ("buy-rune", "Buy a rune listing", vec![vec![FIRST_RUNE]]),
                (
                    "buy-two-runes",
                    "Buy two rune listings",
                    vec![vec![FIRST_RUNE], vec![SECOND_RUNE]],
                ),
            ] {
                let (mut wallet, entry, parents) = rune_buy(&listings, 15_000);
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = (|| {
                    let review = review_rune_buy(&mut wallet, &entry, &parents, &listings)?;
                    let mut analysis = serde_json::to_value(&review.analysis).unwrap();
                    let mut facts = serde_json::to_value(review).unwrap();
                    facts.as_object_mut().unwrap().remove("analysis");
                    analysis["foreign_facts"] = facts;
                    prepared(&mut wallet, vec![entry], vec![analysis])
                })();
                push(id, "Buy", title, wallet_info, result, request);
            }

            // Undeclared site PSBTs with foreign inputs (generic resolver).
            for (id, title, mode, inscription) in [
                (
                    "incoming-acp",
                    "Receive an inscription · seller signed SINGLE|ACP",
                    131u32,
                    true,
                ),
                (
                    "incoming-all",
                    "Receive an inscription · seller signed ALL",
                    1,
                    true,
                ),
                (
                    "cardinal-swap",
                    "Combine with another party's plain bitcoin",
                    131,
                    false,
                ),
                (
                    "incoming-none",
                    "Receive an inscription · seller signed NONE|ACP",
                    130,
                    true,
                ),
            ] {
                let (mut wallet, mut entry, foreign) = buy_fixture(
                    AddressScheme::Dual,
                    PaymentAddressType::NativeSegwit,
                    1,
                    |_, _| {},
                );
                let mut psbt = decode(&entry.psbt);
                psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(mode));
                resign_foreign(&mut psbt, &foreign);
                entry.psbt = encode(&psbt);
                let wallet_info = wallet_json(&wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: vec![entry.clone()],
                })
                .ok();
                let result = generic_row(
                    &mut wallet,
                    entry,
                    foreign,
                    &if inscription {
                        vec![(ab(0), 0)]
                    } else {
                        vec![]
                    },
                );
                push(id, "Site request", title, wallet_info, result, request);
            }

            // The actual resolver against configured backends returning stale or missing evidence.
            for (case, id, title) in [
                (
                    "unconfirmed",
                    "blocked-unconfirmed",
                    "Seller's parent transaction is unconfirmed",
                ),
                ("spent", "blocked-spent", "Seller's coin was already spent"),
                (
                    "indexer-lag",
                    "blocked-indexer",
                    "Asset index is behind the chain",
                ),
                (
                    "parent-missing",
                    "blocked-missing",
                    "Parent transaction unavailable",
                ),
            ] {
                let (request, wallet_info, error) = blocked_marker(case).await;
                push(id, "Blocked", title, wallet_info, Err(error), Some(request));
            }

            // Wallet-only transactions through analyzePsbt (no foreign inputs).
            // Zinc accounts receive and take change at their one Taproot address.
            let taproot_change =
                |own: &OwnWallet| own.wallet.peek_taproot_address(0).script_pubkey();
            type OwnCaseFactory = Box<dyn Fn() -> (OwnWallet, Vec<PsbtSigningEntryV1>)>;
            let own_cases: Vec<(&str, &str, OwnCaseFactory)> = vec![
                (
                    "send-inscription",
                    "Send your inscription",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let entry = own_entry(
                            "send",
                            &own,
                            &[&own.first, &own.second],
                            vec![
                                out(20_000, external_taproot()),
                                out(19_000, taproot_change(&own)),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "burn-inscription",
                    "Inscription routed to OP_RETURN",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let entry = own_entry(
                            "burn",
                            &own,
                            &[&own.first],
                            vec![out(546, op_return()), out(18_454, taproot_change(&own))],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "non-taproot",
                    "Send your inscription to a SegWit address",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let entry = own_entry(
                            "segwit",
                            &own,
                            &[&own.first, &own.second],
                            vec![
                                out(20_000, external_segwit()),
                                out(19_000, taproot_change(&own)),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "merge-postage",
                    "Merge your inscription into a large output",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let entry = own_entry(
                            "merge",
                            &own,
                            &[&own.first, &own.second],
                            vec![out(39_000, external_taproot())],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "dust-output",
                    "Payment with a dust output",
                    Box::new(move || {
                        let own = own_wallet(false, None, false);
                        let entry = own_entry(
                            "dust",
                            &own,
                            &[&own.second],
                            vec![
                                out(100, external_taproot()),
                                out(18_900, taproot_change(&own)),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "high-fee",
                    "Payment with a very high fee",
                    Box::new(move || {
                        let own = own_wallet(false, None, false);
                        let entry = own_entry(
                            "fee",
                            &own,
                            &[&own.second],
                            vec![out(5_000, external_taproot())],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "rare-sat-out",
                    "Your uncommon sat goes to another wallet",
                    Box::new(move || {
                        let own = own_wallet(false, Some((0, "uncommon")), false);
                        let entry = own_entry(
                            "rare",
                            &own,
                            &[&own.second],
                            vec![
                                out(1_000, external_taproot()),
                                out(18_000, taproot_change(&own)),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "rare-sat-fee",
                    "Your uncommon sat paid as fee",
                    Box::new(move || {
                        let own = own_wallet(false, Some((19_900, "uncommon")), false);
                        let entry = own_entry(
                            "rarefee",
                            &own,
                            &[&own.second],
                            vec![out(19_000, external_taproot())],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "rune-default-own",
                    "Runes without a runestone · default to you",
                    Box::new(move || {
                        let own = own_wallet(false, None, true);
                        let entry = own_entry(
                            "runeown",
                            &own,
                            &[&own.second, &own.first],
                            vec![
                                out(20_000, taproot_change(&own)),
                                out(19_000, external_taproot()),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "rune-default-external",
                    "Runes without a runestone · default to another wallet",
                    Box::new(move || {
                        let own = own_wallet(false, None, true);
                        let entry = own_entry(
                            "runeext",
                            &own,
                            &[&own.second, &own.first],
                            vec![
                                out(20_000, external_taproot()),
                                out(19_000, taproot_change(&own)),
                            ],
                            None,
                        );
                        (own, vec![entry])
                    }),
                ),
                // A rune listing: the seller signs SINGLE|ANYONECANPAY over the
                // rune coin, paired with its payout; the buyer completes it later.
                (
                    "list-rune",
                    "List a rune",
                    Box::new(move || {
                        let own = own_wallet_with(
                            false,
                            None,
                            &[(false, "840000:3", "ZINC•TEST•RUNE", 125_000)],
                        );
                        let entry = own_entry(
                            "listrune",
                            &own,
                            &[&own.second],
                            vec![out(35_000, taproot_change(&own))],
                            Some(131),
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "list-two-runes",
                    "List two runes · one PSBT each",
                    Box::new(move || {
                        let own = own_wallet_with(
                            false,
                            None,
                            &[
                                (false, "840000:3", "ZINC•TEST•RUNE", 125_000),
                                (true, "840001:7", "SECOND•TEST•RUNE", 9_000),
                            ],
                        );
                        let first = own_entry(
                            "listrune1",
                            &own,
                            &[&own.second],
                            vec![out(35_000, taproot_change(&own))],
                            Some(131),
                        );
                        let second = own_entry(
                            "listrune2",
                            &own,
                            &[&own.first],
                            vec![out(30_000, taproot_change(&own))],
                            Some(131),
                        );
                        (own, vec![first, second])
                    }),
                ),
                // The same SINGLE|ANYONECANPAY shape for an inscription, with no
                // sale declaration: the generic path refuses it identically.
                (
                    "list-inscription-acp",
                    "List an inscription · SINGLE|ACP, no sale declaration",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let entry = own_entry(
                            "listacp",
                            &own,
                            &[&own.first],
                            vec![out(35_000, taproot_change(&own))],
                            Some(131),
                        );
                        (own, vec![entry])
                    }),
                ),
                (
                    "batch-mixed",
                    "Batch: send inscription + very high fee payment",
                    Box::new(move || {
                        let own = own_wallet(true, None, false);
                        let send = own_entry(
                            "send",
                            &own,
                            &[&own.first],
                            vec![out(19_500, external_taproot())],
                            None,
                        );
                        let fee = own_entry(
                            "fee",
                            &own,
                            &[&own.second],
                            vec![out(5_000, external_taproot())],
                            None,
                        );
                        (own, vec![send, fee])
                    }),
                ),
            ];
            for (id, title, build) in own_cases {
                let (mut own, entries) = build();
                let wallet_info = wallet_json(&own.wallet);
                let request = serde_json::to_value(PsbtBatchRequestV1 {
                    version: 1,
                    review: None,
                    entries: entries.clone(),
                })
                .ok();
                let result = own_row(&mut own, entries);
                push(id, "Your wallet", title, wallet_info, result, request);
            }

            // Record what the stand-in indexer reports for each inscription, so
            // hosts resolve numbers through their normal indexer lookup.
            for row in &mut rows {
                let mut numbers = serde_json::Map::new();
                for analysis in row["prepared"]["analyses"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                {
                    for side in ["inputs", "outputs"] {
                        for item in analysis[side].as_array().cloned().unwrap_or_default() {
                            for id in item["inscriptions"].as_array().cloned().unwrap_or_default() {
                                let id = id.as_str().unwrap().to_string();
                                numbers.insert(id.clone(), inscription_number(&id).into());
                            }
                        }
                    }
                }
                row["inscriptionInfo"] = numbers
                    .iter()
                    .map(|(id, number)| (id.clone(), serde_json::json!({"number": number, "contentType": inscription_content_type(id)})))
                    .collect::<serde_json::Map<_, _>>()
                    .into();
            }
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
                .unwrap();
            file.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
                .unwrap();
        }
    }
}
