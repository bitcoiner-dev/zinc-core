//! Generic PSBT review and wallet-bounded review authority.

use super::purchase::{
    context_current, entry_hash, sources_hash, PurchaseContext, PurchaseReviewCapture,
    ResolvedPurchaseReview, MAX_GENERIC_PARENT_BYTES,
};
use crate::builder::{wasm_now_secs, ZincWallet};
#[cfg(test)]
use crate::ordinals::client::ResolvedAssets;
use crate::ordinals::shield::AnalysisResult;
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_authority::{review_evidence_is_fresh, ReviewAuthority};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bitcoin::psbt::Psbt;
use bitcoin::{Transaction, Txid};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Authenticated transaction facts for an ordinary site PSBT. Site captions and
/// inferred participant roles cannot establish action semantics.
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
    pub(super) context: PurchaseContext,
    entry_psbt: String,
    request_hash: String,
    foreign_transactions: BTreeMap<Txid, Transaction>,
    pub(super) observed_at: u64,
    sources_sha256: String,
    review: GenericPsbtReviewV1,
}
impl ZincWallet {
    pub(super) fn generic_entry_requires_backend_review(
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
    /// Capture a generic foreign-input review while temporarily admitting
    /// child-bound unconfirmed wallet change authorizations for this entry only.
    /// Does not mutate global `classified_outpoints`.
    pub fn capture_generic_psbt_review_with_unconfirmed_change(
        &mut self,
        entry: &PsbtSigningEntryV1,
        authorizations: &[crate::unconfirmed_change::VerifiedUnconfirmedChangeAuthorization],
    ) -> Result<PurchaseReviewCapture, String> {
        let options = entry.effective_options()?;
        let extra_clean = self.verify_unconfirmed_change_authorizations_for_child(
            &entry.psbt,
            Some(&options),
            authorizations,
        )?;
        let mut capture = self.capture_generic_psbt_review_for_signer(entry, false)?;
        capture.plain_wallet_outputs.extend(extra_clean);
        Ok(capture)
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
        }) || resolved
            .foreign_assets
            .rare_sat_outpoints
            .iter()
            .any(|(outpoint, summary)| {
                capture.foreign.get(outpoint).is_none_or(|out| {
                    summary
                        .sats
                        .iter()
                        .any(|sat| sat.offset >= out.value.to_sat())
                })
            })
            || resolved
                .foreign_assets
                .outpoint_runes
                .iter()
                .any(|(outpoint, held)| {
                    let mut seen = BTreeSet::new();
                    !capture.foreign.contains_key(outpoint)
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
        // actual destination output (the destination need not be ours), or when
        // splitting a multi-inscription lot into separate buyer vault outputs,
        // require every sat of the lot interval to land in non-dust vault
        // outputs that each receive an inscription from that lot.
        let mut start = 0u64;
        for (index, input) in prepared.unsigned_tx.input.iter().enumerate() {
            let value = prepared
                .spend_utxo(index)
                .map_err(|_| "generic.missing_prevout")?
                .value
                .to_sat();
            let end = start.checked_add(value).ok_or("generic.money_overflow")?;
            let mut dest_vouts = BTreeSet::new();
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
                    .ok_or("generic.money_overflow")?;
                let output_end = output_start
                    .checked_add(prepared.unsigned_tx.output[destination].value.to_sat())
                    .ok_or("generic.money_overflow")?;
                if start < output_start || end > output_end {
                    return Err("generic.postage_not_preserved".into());
                }
            } else if dest_vouts.len() > 1 {
                let mut output_start = 0u64;
                let mut preserved = 0u64;
                for (vout, output) in prepared.unsigned_tx.output.iter().enumerate() {
                    let output_end = output_start
                        .checked_add(output.value.to_sat())
                        .ok_or("generic.money_overflow")?;
                    let overlap = end.min(output_end).saturating_sub(start.max(output_start));
                    if overlap > 0 {
                        if !dest_vouts.contains(&vout)
                            || !self.vault_wallet.is_mine(output.script_pubkey.clone())
                            || output.script_pubkey.is_op_return()
                            || analysis.outputs.get(vout).is_none_or(|row| row.is_dust)
                        {
                            return Err("generic.postage_not_preserved".into());
                        }
                        preserved = preserved
                            .checked_add(overlap)
                            .ok_or("generic.money_overflow")?;
                    }
                    output_start = output_end;
                }
                if preserved != value {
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

    pub(super) fn apply_wallet_bounded_review(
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
        if indices.is_empty() || !self.signer.is_seed() {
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
    pub(super) fn require_generic_review(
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
        let capture = if wallet.signer.is_hardware() {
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
