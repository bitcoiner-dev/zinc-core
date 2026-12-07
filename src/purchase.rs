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
mod tests;
