//! External PSBT authorization. Transaction ancestry establishes dependencies.
//! A site cannot use it to declare intent, execution order or signing authority.
use super::{
    current, fresh, money, recovery, request_hash, sources, state, wasm_now_secs, BTreeMap,
    BTreeSet, Deserialize, Engine, Hash, HashMap, PreparedSaleEntry, PreparedSaleScript, Psbt,
    PsbtBatchRequestV1, PsbtSigningEntryV1, ResolvedSaleKey, ResolvedSaleReview, ReviewAuthority,
    SaleContext, SaleLeaf, SaleReviewCapture, ScriptBuf, Serialize, TapLeafHash, TapSighashType,
    Txid, ZincWallet, STANDARD,
};
use crate::ordinals::shield::{
    analyze_psbt_with_context, AnalysisResult, KnownRareSats, KnownRunes, ShieldContext,
    WarningLevel,
};
use crate::psbt_batch::{PsbtEntrySigningPlanV1, ResolvedPsbtOperationV1};
use crate::review_facts::{ReviewReasonCodeV1, ReviewReasonV1};
use crate::signature_authorization::{input_commitment, InputCommitmentV1};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedInputV1 {
    pub input_index: usize,
    pub outpoint: String,
    pub value_sats: u64,
    pub inscription_ids: Vec<String>,
    /// Exact authenticated holdings being authorized, never a delivery claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runes: Vec<crate::ordinals::runes::RuneAmount>,
    pub commitment: InputCommitmentV1,
    pub committed_owned_payment_sats: u64,
    pub signing_address: String,
    pub conditions: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAuthorizationFactsV1 {
    pub version: u8,
    pub unsigned_txid: String,
    pub inputs: Vec<AuthorizedInputV1>,
    pub owned_output_indices: Vec<usize>,
    /// Complete only for the authenticated input state, never a promise about
    /// inscriptions a still-unsigned ancestor's eventual witness may create.
    pub asset_set_verified: bool,
    pub future_fee_verified: bool,
    pub asset_destination_verified: bool,
    pub payment_exclusivity: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAuthorizationEntryV1 {
    pub id: String,
    pub analysis: AnalysisResult,
    pub authorization: SignatureAuthorizationFactsV1,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAuthorizationBatchV1 {
    pub version: u8,
    pub request_sha256: String,
    pub review_id: String,
    pub entries: Vec<SignatureAuthorizationEntryV1>,
}
pub struct AuthorizationReviewCapture {
    request: PsbtBatchRequestV1,
    source: SaleReviewCapture,
    affected: BTreeSet<usize>,
    psbts: Vec<Psbt>,
    ticket: String,
    unconfirmed_foreign_targets: BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    unconfirmed_foreign_entries: Vec<(usize, crate::psbt_batch::ParentEvidenceV1)>,
}
pub struct ResolvedAuthorizationReview {
    capture: AuthorizationReviewCapture,
    source: ResolvedSaleReview,
    unconfirmed_foreign_txs: BTreeMap<Txid, bitcoin::Transaction>,
    unconfirmed_foreign_txids: BTreeSet<Txid>,
    unconfirmed_foreign_roots: BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
}
pub(crate) struct VerifiedAuthorizationBatch {
    context: SaleContext,
    observed_at: u64,
    sources_sha256: String,
    review: SignatureAuthorizationBatchV1,
    prepared: BTreeMap<usize, PreparedSaleEntry>,
    plans: BTreeMap<usize, PsbtEntrySigningPlanV1>,
}
fn mode(entry: &PsbtSigningEntryV1, psbt: &Psbt, index: usize) -> Result<u8, String> {
    let input = psbt
        .inputs
        .get(index)
        .ok_or("authorization.invalid_selection")?;
    let explicit = entry.options.sighash.map(u32::from);
    if explicit
        .zip(input.sighash_type)
        .is_some_and(|(m, v)| m != v.to_u32())
    {
        return Err("signing.conflicting_sighash".into());
    }
    let mode = explicit
        .or(input
            .sighash_type
            .map(bitcoin::psbt::PsbtSighashType::to_u32))
        .unwrap_or(u32::from(
            !psbt
                .spend_utxo(index)
                .map_err(|_| "authorization.missing_prevout")?
                .script_pubkey
                .is_p2tr(),
        ));
    u8::try_from(mode).map_err(|_| "authorization.invalid_sighash".into())
}
fn decode(entry: &PsbtSigningEntryV1) -> Result<Psbt, String> {
    Psbt::deserialize(
        &STANDARD
            .decode(&entry.psbt)
            .map_err(|_| "authorization.invalid_request")?,
    )
    .map_err(|_| "authorization.invalid_request".into())
}
// A specific burn claim requires reliable, authenticated sat flow. Unknown
// flow remains a generic refusal; neither case creates signing authority.
fn require_authorization_asset_flow(analysis: &AnalysisResult) -> Result<(), String> {
    if !analysis.sat_flow_reliable {
        return Err("authorization.asset_flow_unverified".into());
    }
    if !analysis.inscriptions_burned.is_empty() {
        return Err(crate::review_facts::blocked(
            "inscription_burn",
            None,
            false,
        ));
    }
    if !analysis.rare_sats_burned.is_empty()
        || analysis
            .rune_actions
            .as_ref()
            .is_some_and(|a| a.is_cenotaph || !a.burned.is_empty())
    {
        return Err("authorization.asset_flow_unverified".into());
    }
    Ok(())
}

#[cfg(feature = "network")]
impl AuthorizationReviewCapture {
    pub async fn resolve(
        self,
        ord: &crate::ordinals::OrdClient,
        chain: &str,
    ) -> Result<ResolvedAuthorizationReview, String> {
        let source = SaleReviewCapture {
            context: self.source.context.clone(),
            request: self.source.request.clone(),
            psbts: self.source.psbts.clone(),
            roots: self.source.roots.clone(),
            network: self.source.network,
        }
        .resolve(ord, chain)
        .await?;
        let mut unconfirmed_foreign_txs = BTreeMap::new();
        let mut unconfirmed_foreign_txids = BTreeSet::new();
        let mut unconfirmed_foreign_roots = BTreeMap::new();
        if !self.unconfirmed_foreign_entries.is_empty() {
            let esplora = crate::builder::configured_esplora_client(chain)
                .map_err(|_| "sale.backend_unavailable")?;
            let (chain_height, ord_height) =
                crate::ancestry::indexed_chain_tip(&esplora, ord, self.source.context.height)
                    .await
                    .map_err(|error| crate::review_facts::blocked(error.0, None, false))?;
            if chain_height < self.source.context.height
                || chain_height > self.source.context.height.saturating_add(2)
            {
                return Err(crate::review_facts::blocked("review_stale", None, false));
            }
            for (pos, parent_evidence) in &self.unconfirmed_foreign_entries {
                let psbt = &self.psbts[*pos];
                let mut entry_targets = BTreeMap::new();
                for input in &psbt.unsigned_tx.input {
                    if let Some(out) = self.unconfirmed_foreign_targets.get(&input.previous_output)
                    {
                        entry_targets.insert(input.previous_output, out.clone());
                    }
                }
                if entry_targets.is_empty() {
                    return Err("sale.prevout_unverified".into());
                }
                let supplied =
                    crate::ancestry::SuppliedParents::collect(psbt, Some(parent_evidence))
                        .map_err(|_| "sale.prevout_unverified".to_string())?;
                let evidence = crate::ancestry::AncestryEvidence::resolve(
                    &esplora,
                    &entry_targets,
                    chain_height,
                    ord_height,
                    &supplied,
                )
                .await
                .map_err(|_| "sale.prevout_unverified".to_string())?;
                // Refuse any cenotaph, etch, mint, or burn in unconfirmed counterparty ancestors.
                evidence
                    .trace_runes(&HashMap::new(), &entry_targets)
                    .map_err(|_| "authorization.asset_flow_unverified".to_string())?;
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
                let foreign_assets = ord
                    .clone()
                    .with_bounded_ancestry_assets()
                    .resolve_assets_for_owned_utxos(&utxos, &scripts, self.source.network)
                    .await
                    .map_err(|_| "sale.classification_unavailable")?;
                // Unconfirmed counterparty funding on exact authorizations must be plain BTC only.
                if !foreign_assets.inscriptions.is_empty()
                    || !foreign_assets.outpoint_runes.is_empty()
                    || !foreign_assets.rare_sat_outpoints.is_empty()
                    || !foreign_assets.protected_outpoints.is_empty()
                {
                    return Err("authorization.additional_assets_unsupported".into());
                }
                for (txid, tx) in evidence.transactions {
                    unconfirmed_foreign_txs.insert(txid, tx);
                }
                unconfirmed_foreign_txids.extend(evidence.unconfirmed);
                for (op, out) in evidence.roots {
                    unconfirmed_foreign_roots.insert(op, out);
                }
            }
        }
        Ok(ResolvedAuthorizationReview {
            capture: self,
            source,
            unconfirmed_foreign_txs,
            unconfirmed_foreign_txids,
            unconfirmed_foreign_roots,
        })
    }
}
impl ZincWallet {
    /// The host asks Core whether authorization is needed; it must not derive
    /// business intent or manufacture sale declarations in JavaScript.
    pub fn signature_authorization_required(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<bool, String> {
        let cached = self
            .authorization_reviews
            .contains_key(&request_hash(request)?);
        Ok(self
            .authorization_candidates(request)?
            .iter()
            .any(|i| cached || request.entries[*i].sale.is_none()))
    }
    // Match ordinary signing's default scope. Custom scripts still need an
    // explicit selection and the existing key/script ownership proofs.
    fn authorization_input_indices(
        &self,
        entry: &PsbtSigningEntryV1,
        psbt: &Psbt,
    ) -> Result<Vec<usize>, String> {
        Ok(entry.effective_options()?.sign_inputs.unwrap_or_else(|| {
            (0..psbt.inputs.len())
                .filter(|i| {
                    psbt.spend_utxo(*i)
                        .is_ok_and(|p| self.owns_output_script(&p.script_pubkey))
                })
                .collect()
        }))
    }
    fn authorization_candidates(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<BTreeSet<usize>, String> {
        request.validate()?;
        let mut affected = BTreeSet::new();
        for (position, entry) in request.entries.iter().enumerate() {
            // Explicit construction/package features keep their own guarantees.
            if entry.purchase.is_some()
                || entry.sale.as_ref().is_some_and(|s| {
                    s.package.is_some() || s.parent_entry_id.is_some() || s.offer.is_some()
                })
            {
                continue;
            }
            let mut psbt = decode(entry)?;
            self.enrich_and_validate_prevouts(&mut psbt)?;
            let indices = self.authorization_input_indices(entry, &psbt)?;
            for index in indices {
                let source = psbt
                    .unsigned_tx
                    .input
                    .get(index)
                    .ok_or("authorization.invalid_selection")?
                    .previous_output;
                if ![0, 1].contains(&mode(entry, &psbt, index)?)
                    || psbt
                        .unsigned_tx
                        .output
                        .iter()
                        .any(|o| !self.owns_output_script(&o.script_pubkey))
                        && self
                            .signing_inscriptions()
                            .any(|a| a.satpoint.outpoint == source)
                {
                    affected.insert(position);
                }
            }
        }
        Ok(affected)
    }
    pub fn capture_signature_authorization_review(
        &mut self,
        request: &PsbtBatchRequestV1,
    ) -> Result<AuthorizationReviewCapture, String> {
        let affected = self.authorization_candidates(request)?;
        if affected.is_empty() {
            return Err("authorization.not_required".into());
        }
        let scoped = self.transaction_scope_tip().is_some();
        if !self.signer.is_seed() || !(fresh(self) || scoped) {
            return Err("authorization.unavailable".into());
        }
        let mut psbts = request
            .entries
            .iter()
            .map(decode)
            .collect::<Result<Vec<_>, _>>()?;
        for p in &mut psbts {
            self.enrich_and_validate_prevouts(p)?;
        }
        if scoped {
            if affected.len() != request.entries.len() {
                return Err("authorization.selection_mismatch".into());
            }
            // No generic signing, unrelated wallet inputs, or custom keys
            // outside the selected carrier and funding set.
            for (entry, psbt) in request.entries.iter().zip(&psbts) {
                let selected = self.authorization_input_indices(entry, psbt)?;
                if !selected.iter().any(|i| {
                    psbt.unsigned_tx.input.get(*i).is_some_and(|input| {
                        self.inscriptions.iter().any(|inscription| {
                            inscription.satpoint.outpoint == input.previous_output
                        })
                    })
                }) {
                    return Err("authorization.selection_mismatch".into());
                }
                for (i, input) in psbt.unsigned_tx.input.iter().enumerate() {
                    let prev = psbt
                        .spend_utxo(i)
                        .map_err(|_| "authorization.missing_prevout")?;
                    let owned = self.owns_output_script(&prev.script_pubkey);
                    if (selected.contains(&i) || owned)
                        && (!owned || !self.classified_outpoints.contains(&input.previous_output))
                    {
                        return Err("authorization.selection_mismatch".into());
                    }
                }
            }
        }
        let txids: BTreeMap<_, _> = psbts
            .iter()
            .enumerate()
            .map(|(i, p)| (p.unsigned_tx.compute_txid(), i))
            .collect();
        if txids.len() != psbts.len() {
            return Err("authorization.duplicate_transaction".into());
        }
        let mut needed = affected.clone();
        let mut pending = affected.iter().map(|i| (*i, 0)).collect::<Vec<_>>();
        while let Some((index, depth)) = pending.pop() {
            if depth > crate::sale_package::MAX_PACKAGE_DEPTH {
                return Err("authorization.ancestry_limit".into());
            }
            for (input_index, input) in psbts[index].unsigned_tx.input.iter().enumerate() {
                if let Some(parent) = txids.get(&input.previous_output.txid) {
                    if *parent == index
                        || psbts[*parent]
                            .unsigned_tx
                            .output
                            .get(input.previous_output.vout as usize)
                            != psbts[index].spend_utxo(input_index).ok()
                    {
                        return Err("authorization.parent_mismatch".into());
                    }
                    if needed.insert(*parent) {
                        pending.push((*parent, depth + 1));
                    }
                }
            }
        }
        let mut roots = BTreeMap::new();
        let mut unconfirmed_foreign_targets = BTreeMap::new();
        let mut unconfirmed_foreign_entries = Vec::new();
        for index in &needed {
            let entry = &request.entries[*index];
            let entry_exact_with_parent_evidence = entry.parent_evidence.as_ref().filter(|_| {
                self.authorization_input_indices(entry, &psbts[*index])
                    .is_ok_and(|indices| {
                        !indices.is_empty()
                            && indices
                                .iter()
                                .all(|i| matches!(mode(entry, &psbts[*index], *i), Ok(0 | 1)))
                    })
            });
            let mut has_foreign_for_evidence = false;
            let mut seen = BTreeSet::new();
            for (i, input) in psbts[*index].unsigned_tx.input.iter().enumerate() {
                if !seen.insert(input.previous_output) {
                    return Err("authorization.duplicate_input".into());
                }
                let output = psbts[*index]
                    .spend_utxo(i)
                    .map_err(|_| "authorization.missing_prevout")?
                    .clone();
                if !txids.contains_key(&input.previous_output.txid) {
                    if entry_exact_with_parent_evidence.is_some()
                        && !self.owns_output_script(&output.script_pubkey)
                    {
                        has_foreign_for_evidence = true;
                        if unconfirmed_foreign_targets
                            .insert(input.previous_output, output.clone())
                            .is_some_and(|old| old != output)
                        {
                            return Err("authorization.parent_mismatch".into());
                        }
                    } else if roots
                        .insert(input.previous_output, output.clone())
                        .is_some_and(|old| old != output)
                    {
                        return Err("authorization.parent_mismatch".into());
                    }
                }
            }
            if let Some(ev) = entry_exact_with_parent_evidence {
                if !has_foreign_for_evidence {
                    return Err("sale.prevout_unverified".into());
                }
                unconfirmed_foreign_entries.push((*index, ev.clone()));
            }
        }
        if roots.is_empty() || roots.len() + unconfirmed_foreign_targets.len() > 32 {
            return Err("authorization.ancestry_limit".into());
        }
        let context = SaleContext {
            scope_policy: self.scope_policy(),
            authority: ReviewAuthority::capture(self, false)?,
            state: state(self)?,
            chain_observed: self.chain_observed_at_unix,
            assets_observed: self.ordinals_observed_at_unix,
            height: self.review_height(),
        };
        let source = SaleReviewCapture {
            context,
            request: request.clone(),
            psbts: needed.iter().map(|i| psbts[*i].clone()).collect(),
            roots,
            network: self.network(),
        };
        let key = format!("authorization:{}", request_hash(request)?);
        let ticket = bitcoin::hashes::sha256::Hash::hash(&rand::random::<[u8; 32]>()).to_string();
        self.generic_review_captures.retain(|_, (_, at)| {
            crate::review_authority::review_evidence_is_fresh(*at, wasm_now_secs())
        });
        if self.generic_review_captures.len() >= 16
            && !self.generic_review_captures.contains_key(&key)
        {
            return Err("authorization.capacity".into());
        }
        self.generic_review_captures
            .insert(key, (ticket.clone(), wasm_now_secs()));
        Ok(AuthorizationReviewCapture {
            request: request.clone(),
            source,
            affected,
            psbts,
            ticket,
            unconfirmed_foreign_targets,
            unconfirmed_foreign_entries,
        })
    }
    pub fn apply_signature_authorization_review(
        &mut self,
        resolved: ResolvedAuthorizationReview,
    ) -> Result<SignatureAuthorizationBatchV1, String> {
        self.apply_signature_authorization_review_inner(resolved)
            .map_err(|error| match error.as_str() {
                "authorization.partial_shape_unqualified"
                | "authorization.single_shape_unqualified"
                | "authorization.rune_scope_unqualified"
                | "authorization.rune_ancestry_unqualified"
                | "authorization.additional_assets_unsupported"
                | "signing.authorization_transaction_version_unqualified" => {
                    crate::review_facts::blocked("unsupported_request", None, true)
                }
                _ => error,
            })
    }
    fn apply_signature_authorization_review_inner(
        &mut self,
        resolved: ResolvedAuthorizationReview,
    ) -> Result<SignatureAuthorizationBatchV1, String> {
        let ResolvedAuthorizationReview {
            capture,
            source,
            unconfirmed_foreign_txs,
            unconfirmed_foreign_txids,
            unconfirmed_foreign_roots,
        } = resolved;
        let hash = request_hash(&capture.request)?;
        let key = format!("authorization:{hash}");
        if !current(self, &capture.source.context, source.observed_at)
            || self
                .generic_review_captures
                .get(&key)
                .is_none_or(|(ticket, _)| ticket != &capture.ticket)
        {
            return Err("authorization.stale_review".into());
        }
        self.generic_review_captures.remove(&key);
        if !source.assets.rare_sat_outpoints.is_empty() {
            return Err("authorization.additional_assets_unsupported".into());
        }
        let mut known_runes = KnownRunes::new();
        for (outpoint, holdings) in &source.assets.outpoint_runes {
            let mut unique = BTreeSet::new();
            if !capture.source.roots.contains_key(outpoint)
                || holdings.is_empty()
                || holdings.iter().any(|(id, amount)| {
                    *amount == 0
                        || !unique.insert(id)
                        || id
                            .parse::<ordinals::RuneId>()
                            .is_ok_and(|r| r.to_string() != *id)
                        || id.parse::<ordinals::RuneId>().is_err()
                })
            {
                return Err("authorization.asset_mismatch".into());
            }
            known_runes.insert((outpoint.txid, outpoint.vout), holdings.clone());
        }
        let mut known = HashMap::<(Txid, u32), Vec<(String, u64)>>::new();
        let mut ids = BTreeSet::new();
        for asset in &source.assets.inscriptions {
            if !ids.insert(asset.id.clone())
                || capture
                    .source
                    .roots
                    .get(&asset.satpoint.outpoint)
                    .is_none_or(|o| asset.satpoint.offset >= o.value.to_sat())
            {
                return Err("authorization.asset_mismatch".into());
            }
            known
                .entry((asset.satpoint.outpoint.txid, asset.satpoint.outpoint.vout))
                .or_default()
                .push((asset.id.clone(), asset.satpoint.offset));
        }
        if source.assets.protected_outpoints.iter().any(|o| {
            !known.contains_key(&(o.txid, o.vout)) && !known_runes.contains_key(&(o.txid, o.vout))
        }) {
            return Err("authorization.classification_unavailable".into());
        }
        for (outpoint, output) in &capture.source.roots {
            if self.owns_output_script(&output.script_pubkey)
                && (!self.signing_input_is_classified(outpoint)
                    || self
                        .signing_runes()
                        .filter(|(o, _)| *o == outpoint)
                        .flat_map(|(_, holdings)| holdings.iter().cloned())
                        .collect::<BTreeSet<_>>()
                        != known_runes
                            .get(&(outpoint.txid, outpoint.vout))
                            .into_iter()
                            .flatten()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                    || self.signing_rare_sats().any(|(o, _)| o == outpoint)
                    || self
                        .signing_inscriptions()
                        .filter(|a| a.satpoint.outpoint == *outpoint)
                        .map(|a| (a.id.clone(), a.satpoint.offset))
                        .collect::<BTreeSet<_>>()
                        != known
                            .get(&(outpoint.txid, outpoint.vout))
                            .into_iter()
                            .flatten()
                            .cloned()
                            .collect())
            {
                return Err("authorization.classification_unavailable".into());
            }
        }
        for (outpoint, expected) in &capture.source.roots {
            if source.transactions.get(&outpoint.txid).is_none_or(|t| {
                t.compute_txid() != outpoint.txid
                    || t.output.get(outpoint.vout as usize) != Some(expected)
            }) {
                return Err("authorization.parent_mismatch".into());
            }
        }
        if unconfirmed_foreign_roots
            .values()
            .any(|out| self.owns_output_script(&out.script_pubkey))
        {
            return Err("authorization.parent_mismatch".into());
        }
        for (outpoint, expected) in &capture.unconfirmed_foreign_targets {
            if unconfirmed_foreign_txs.get(&outpoint.txid).is_none_or(|t| {
                t.compute_txid() != outpoint.txid
                    || t.output.get(outpoint.vout as usize) != Some(expected)
            }) {
                return Err("authorization.parent_mismatch".into());
            }
        }
        let mut psbts = capture.psbts.clone();
        let ancestors: BTreeSet<_> = capture
            .source
            .psbts
            .iter()
            .map(|p| p.unsigned_tx.compute_txid())
            .collect();
        // Topological evidence evaluation is independent of caller order. It
        // neither changes transactions nor turns an edge into workflow intent.
        let mut pending = ancestors.clone();
        let mut finished = BTreeSet::new();
        let mut depths = BTreeMap::<Txid, usize>::new();
        let mut uncertain = BTreeSet::new();
        // An explicit carrier disposal can cover a new output only when its
        // entire sat interval is exactly an already-classified owned carrier.
        // This does not classify new/change outputs as clean or spendable.
        let mut carriers: BTreeSet<_> = capture
            .source
            .roots
            .iter()
            .filter(|(outpoint, output)| {
                self.owns_output_script(&output.script_pubkey)
                    && known
                        .get(&(outpoint.txid, outpoint.vout))
                        .is_some_and(|ids| !ids.is_empty())
            })
            .map(|(outpoint, _)| *outpoint)
            .collect();
        while !pending.is_empty() {
            let ready: Vec<_> = pending
                .iter()
                .filter(|id| {
                    capture
                        .source
                        .psbts
                        .iter()
                        .find(|p| p.unsigned_tx.compute_txid() == **id)
                        .is_some_and(|p| {
                            p.unsigned_tx.input.iter().all(|i| {
                                !ancestors.contains(&i.previous_output.txid)
                                    || finished.contains(&i.previous_output.txid)
                            })
                        })
                })
                .copied()
                .collect();
            if ready.is_empty() {
                return Err("authorization.ancestry_cycle".into());
            }
            for id in ready {
                let parent = capture
                    .source
                    .psbts
                    .iter()
                    .find(|p| p.unsigned_tx.compute_txid() == id)
                    .unwrap();
                let depth = parent
                    .unsigned_tx
                    .input
                    .iter()
                    .filter_map(|i| depths.get(&i.previous_output.txid))
                    .max()
                    .map_or(0, |d| d + 1);
                if depth > crate::sale_package::MAX_PACKAGE_DEPTH {
                    return Err("authorization.ancestry_limit".into());
                }
                depths.insert(id, depth);
                if psbts.iter().any(|p| {
                    p.unsigned_tx
                        .input
                        .iter()
                        .any(|i| i.previous_output.txid == id)
                }) {
                    let mut uncertain_witness = parent
                        .unsigned_tx
                        .input
                        .iter()
                        .any(|input| uncertain.contains(&input.previous_output.txid));
                    for (i, input) in parent.inputs.iter().enumerate() {
                        let prev = parent
                            .spend_utxo(i)
                            .map_err(|_| "authorization.missing_prevout")?;
                        if prev.script_pubkey.is_p2wpkh()
                            && input.witness_script.is_none()
                            && input.tap_scripts.is_empty()
                            && input.tap_merkle_root.is_none()
                        {
                            // P2WPKH is NOT a witness-independent cleanliness
                            // proof. Carry the uncertainty into every child.
                            uncertain_witness = true;
                        } else if !self.owns_output_script(&prev.script_pubkey)
                            || !input.tap_scripts.is_empty()
                            || input.tap_merkle_root.is_some()
                            || input.witness_script.is_some()
                            || !prev.script_pubkey.is_p2tr()
                        {
                            return Err("authorization.ancestor_witness_unqualified".into());
                        }
                    }
                    let mut input_start = 0u64;
                    for (i, input) in parent.unsigned_tx.input.iter().enumerate() {
                        let value = parent
                            .spend_utxo(i)
                            .map_err(|_| "authorization.missing_prevout")?
                            .value
                            .to_sat();
                        if carriers.contains(&input.previous_output) {
                            let mut output_start = 0u64;
                            for (vout, output) in parent.unsigned_tx.output.iter().enumerate() {
                                if input_start == output_start && value == output.value.to_sat() {
                                    carriers.insert(bitcoin::OutPoint::new(id, vout as u32));
                                }
                                output_start = output_start
                                    .checked_add(output.value.to_sat())
                                    .ok_or("authorization.money_range")?;
                            }
                        }
                        input_start = input_start
                            .checked_add(value)
                            .ok_or("authorization.money_range")?;
                    }
                    if uncertain_witness {
                        uncertain.insert(id);
                    }
                    match ordinals::Runestone::decipher(&parent.unsigned_tx) {
                        Some(ordinals::Artifact::Cenotaph(_)) => {
                            return Err("authorization.asset_flow_unverified".into());
                        }
                        Some(ordinals::Artifact::Runestone(rs))
                            if rs.etching.is_some()
                                || rs.mint.is_some()
                                || rs.edicts.len() > crate::ancestry::MAX_ANCESTOR_RUNE_EDICTS =>
                        {
                            return Err("authorization.asset_flow_unverified".into());
                        }
                        None | Some(ordinals::Artifact::Runestone(_)) => {}
                    }
                    let analysis = self.authorization_analysis(parent, &known, &known_runes)?;
                    require_authorization_asset_flow(&analysis)?;
                    if !analysis.new_inscriptions.is_empty() {
                        return Err("authorization.asset_flow_unverified".into());
                    }
                    if let Some(actions) = analysis.rune_actions.as_ref() {
                        if actions.is_cenotaph
                            || !actions.burned.is_empty()
                            || actions.etching.is_some()
                            || actions.mint.is_some()
                            || actions.mint_amount_unknown
                        {
                            return Err("authorization.asset_flow_unverified".into());
                        }
                        // An ancestor carrying runes must commit to the whole
                        // split transaction (ALL/DEFAULT only) and route every
                        // rune-carrying output into `vault_wallet` (non-dust).
                        if parent
                            .inputs
                            .iter()
                            .any(|i| i.sighash_type.is_some_and(|s| !matches!(s.to_u32(), 0 | 1)))
                        {
                            return Err("authorization.rune_ancestry_unqualified".into());
                        }
                        let mut input_totals = BTreeMap::<ordinals::RuneId, u128>::new();
                        for input in &parent.unsigned_tx.input {
                            if let Some(held) = known_runes
                                .get(&(input.previous_output.txid, input.previous_output.vout))
                            {
                                for (id_str, amount) in held {
                                    let rune_id = id_str
                                        .parse::<ordinals::RuneId>()
                                        .map_err(|_| "authorization.asset_flow_unverified")?;
                                    let entry = input_totals.entry(rune_id).or_insert(0);
                                    *entry = entry
                                        .checked_add(*amount)
                                        .ok_or("authorization.asset_flow_unverified")?;
                                }
                            }
                        }
                        if !input_totals.is_empty() {
                            let mut output_totals = BTreeMap::<ordinals::RuneId, u128>::new();
                            for output in &analysis.outputs {
                                if output.runes.is_empty() {
                                    continue;
                                }
                                let txout = parent
                                    .unsigned_tx
                                    .output
                                    .get(output.vout as usize)
                                    .ok_or("authorization.asset_flow_unverified")?;
                                if txout.script_pubkey.is_op_return()
                                    || output.is_dust
                                    || !self.vault_wallet.is_mine(txout.script_pubkey.clone())
                                {
                                    return Err("authorization.rune_ancestry_unqualified".into());
                                }
                                let mut held = Vec::with_capacity(output.runes.len());
                                for rune in &output.runes {
                                    let rune_id = rune
                                        .rune_id
                                        .parse::<ordinals::RuneId>()
                                        .map_err(|_| "authorization.asset_flow_unverified")?;
                                    let units = rune
                                        .amount
                                        .parse::<u128>()
                                        .map_err(|_| "authorization.asset_flow_unverified")?;
                                    if rune_id == ordinals::RuneId::default()
                                        || rune_id.to_string() != rune.rune_id
                                        || units == 0
                                    {
                                        return Err("authorization.asset_flow_unverified".into());
                                    }
                                    let entry = output_totals.entry(rune_id).or_insert(0);
                                    *entry = entry
                                        .checked_add(units)
                                        .ok_or("authorization.asset_flow_unverified")?;
                                    held.push((rune.rune_id.clone(), units));
                                }
                                known_runes.insert((id, output.vout), held);
                                carriers.insert(bitcoin::OutPoint::new(id, output.vout));
                            }
                            if output_totals != input_totals {
                                return Err("authorization.asset_flow_unverified".into());
                            }
                        }
                    }
                    for (asset, destination) in analysis.inscription_destinations {
                        known
                            .entry((
                                id,
                                destination
                                    .vout
                                    .ok_or("authorization.asset_flow_unverified")?,
                            ))
                            .or_default()
                            .push((asset, destination.offset));
                    }
                }
                pending.remove(&id);
                finished.insert(id);
            }
        }
        for p in &mut psbts {
            for (i, input) in p.inputs.iter_mut().enumerate() {
                let outpoint = p.unsigned_tx.input[i].previous_output;
                if let Some(parent) = source
                    .transactions
                    .get(&outpoint.txid)
                    .cloned()
                    .or_else(|| unconfirmed_foreign_txs.get(&outpoint.txid).cloned())
                    .or_else(|| {
                        capture
                            .source
                            .psbts
                            .iter()
                            .find(|p| p.unsigned_tx.compute_txid() == outpoint.txid)
                            .map(|p| p.unsigned_tx.clone())
                    })
                {
                    input.non_witness_utxo = Some(parent);
                }
            }
        }
        let mut prepared = BTreeMap::new();
        let mut plans = BTreeMap::new();
        let mut entries = Vec::new();
        for position in &capture.affected {
            let entry = &capture.request.entries[*position];
            let asset_set_verified = !psbts[*position]
                .unsigned_tx
                .input
                .iter()
                .any(|input| uncertain.contains(&input.previous_output.txid));
            if !asset_set_verified
                && entry
                    .effective_options()?
                    .sign_inputs
                    .as_ref()
                    .is_none_or(|indices| {
                        indices
                            .iter()
                            .any(|i| !matches!(mode(entry, &psbts[*position], *i), Ok(129 | 131)))
                    })
            {
                return Err("authorization.carrier_provenance_unqualified".into());
            }
            if !asset_set_verified
                && psbts[*position]
                    .unsigned_tx
                    .input
                    .iter()
                    .any(|input| !carriers.contains(&input.previous_output))
            {
                return Err("authorization.carrier_provenance_unqualified".into());
            }
            let (item, mut plan, mut review) = self.prepare_signature_authorization_entry(
                entry,
                &psbts[*position],
                &known,
                &known_runes,
                &source.assets.rune_infos,
            )?;
            if !asset_set_verified {
                review.authorization.asset_set_verified = false;
                review.analysis.assets_verified = false;
                plan.review_facts.reasons.push(ReviewReasonV1::new(
                    ReviewReasonCodeV1::AssetsUnverified,
                    None,
                ));
            }
            for input in &mut review.analysis.inputs {
                let txid = input
                    .txid
                    .parse::<Txid>()
                    .map_err(|_| "authorization.parent_mismatch")?;
                input.confirmation = Some(
                    if ancestors.contains(&txid) || unconfirmed_foreign_txids.contains(&txid) {
                        crate::review_facts::InputConfirmationStatus::Unconfirmed
                    } else {
                        crate::review_facts::InputConfirmationStatus::Confirmed
                    },
                );
            }
            plan.review_facts.input_confirmations = review
                .analysis
                .inputs
                .iter()
                .enumerate()
                .map(|(i, input)| crate::review_facts::InputConfirmationV1 {
                    input_index: i,
                    txid: input.txid.clone(),
                    status: input.confirmation.unwrap(),
                })
                .collect();
            prepared.insert(*position, item);
            plans.insert(*position, plan);
            entries.push(review);
        }
        let review = SignatureAuthorizationBatchV1 {
            version: 1,
            request_sha256: hash.clone(),
            review_id: capture.ticket.clone(),
            entries,
        };
        self.authorization_reviews.clear();
        self.authorization_reviews.insert(
            hash,
            VerifiedAuthorizationBatch {
                context: capture.source.context,
                observed_at: source.observed_at,
                sources_sha256: source.sources_sha256,
                review: review.clone(),
                prepared,
                plans,
            },
        );
        Ok(review)
    }
    fn authorization_analysis(
        &self,
        psbt: &Psbt,
        known: &HashMap<(Txid, u32), Vec<(String, u64)>>,
        known_runes: &KnownRunes,
    ) -> Result<AnalysisResult, String> {
        let mut analysis = analyze_psbt_with_context(
            psbt,
            &ShieldContext {
                known_inscriptions: known,
                known_runes,
                known_rare_sats: &KnownRareSats::new(),
                input_scope: None,
                network: self.network(),
                mint_terms: &HashMap::new(),
                assets_verified: true,
            },
        )
        .map_err(|_| "authorization.analysis_unavailable")?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        Ok(analysis)
    }
    fn authorization_key_address(&self, key: &ResolvedSaleKey) -> Result<String, String> {
        let layout = self.signing_layout.ok_or("signing.capability_missing")?;
        let wallet = if layout.vault.purpose == key.purpose {
            &self.vault_wallet
        } else {
            self.payment_wallet
                .as_ref()
                .filter(|_| layout.payment.is_some_and(|b| b.purpose == key.purpose))
                .ok_or("signing.key_not_owned")?
        };
        let chain = if key.chain == 0 {
            bdk_wallet::KeychainKind::External
        } else {
            bdk_wallet::KeychainKind::Internal
        };
        let index = if self.derivation_mode == crate::builder::DerivationMode::Index {
            0
        } else {
            key.index
        };
        let descriptor = wallet
            .public_descriptor(chain)
            .at_derivation_index(index)
            .map_err(|_| "signing.invalid_origin")?;
        bitcoin::Address::from_script(&descriptor.script_pubkey(), self.network())
            .map(|a| a.to_string())
            .map_err(|_| "signing.invalid_address".into())
    }
    fn prepare_signature_authorization_entry(
        &self,
        entry: &PsbtSigningEntryV1,
        psbt: &Psbt,
        known: &HashMap<(Txid, u32), Vec<(String, u64)>>,
        known_runes: &KnownRunes,
        rune_infos: &HashMap<String, crate::ordinals::types::RuneInfo>,
    ) -> Result<
        (
            PreparedSaleEntry,
            PsbtEntrySigningPlanV1,
            SignatureAuthorizationEntryV1,
        ),
        String,
    > {
        money(psbt.unsigned_tx.output.iter().map(|o| o.value.to_sat()))?;
        let indices = self.authorization_input_indices(entry, psbt)?;
        if indices.is_empty() {
            return Err("authorization.invalid_selection".into());
        }
        if entry
            .options
            .signing_addresses
            .as_ref()
            .is_some_and(|items| items.iter().any(|c| !indices.contains(&c.input_index)))
        {
            return Err("authorization.address_mismatch".into());
        }
        for i in 0..psbt.inputs.len() {
            let prevout = psbt
                .spend_utxo(i)
                .map_err(|_| "authorization.missing_prevout")?;
            if self.owns_output_script(&prevout.script_pubkey) && !indices.contains(&i) {
                return Err("authorization.unselected_wallet_input".into());
            }
        }
        let mut working = psbt.clone();
        let mut facts = Vec::new();
        let mut operations = Vec::new();
        let mut scripts = Vec::new();
        let mut standard = Vec::new();
        let mut recovery = None;
        let mut partial = false;
        for index in &indices {
            let mode = mode(entry, psbt, *index)?;
            working.inputs[*index].sighash_type =
                Some(bitcoin::psbt::PsbtSighashType::from_u32(u32::from(mode)));
            let commitment = input_commitment(psbt, *index, mode)?;
            let prevout = psbt
                .spend_utxo(*index)
                .map_err(|_| "authorization.missing_prevout")?;
            let source = psbt.unsigned_tx.input[*index].previous_output;
            let assets = known
                .get(&(source.txid, source.vout))
                .cloned()
                .unwrap_or_default();
            let weak = ![0, 1].contains(&mode);
            // This one-input authorization is completed by adding funding.
            // Non-ACP SINGLE fixes the input set and cannot support that shape.
            if mode == 3 {
                return Err("authorization.single_shape_unqualified".into());
            }
            partial |= weak;
            if weak
                && (psbt.inputs.len() != 1
                    || psbt.outputs.is_empty()
                    || mode != 0x81 && psbt.outputs.len() != 1
                    || *index != 0
                    || entry.options.finalize
                    || !prevout.script_pubkey.is_p2tr())
            {
                return Err("authorization.partial_shape_unqualified".into());
            }
            let record = &psbt.inputs[*index];
            if record.tap_key_sig.is_some()
                || !record.tap_script_sigs.is_empty()
                || !record.partial_sigs.is_empty()
                || record.final_script_sig.is_some()
                || record.final_script_witness.is_some()
            {
                return Err("authorization.already_signed".into());
            }
            let mut signing_address =
                bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                    .map_err(|_| "authorization.invalid_address")?
                    .to_string();
            let mut conditions = Vec::new();
            if weak {
                // Receiving ownership belongs to the installed wallet context.
                // A stale site's payment address must not silently expand it.
                if !commitment
                    .committed_output_indices
                    .iter()
                    .any(|i| self.owns_output_script(&psbt.unsigned_tx.output[*i].script_pubkey))
                {
                    return Err(crate::review_facts::blocked(
                        "payment_address_mismatch",
                        Some(*index),
                        false,
                    ));
                }
                let payment = money(
                    commitment
                        .committed_output_indices
                        .iter()
                        .map(|i| &psbt.unsigned_tx.output[*i])
                        .filter(|o| self.owns_output_script(&o.script_pubkey))
                        .map(|o| o.value.to_sat()),
                )?;
                if payment < prevout.value.to_sat()
                    || (mode != 0x81 || psbt.outputs.len() > 1) && payment == prevout.value.to_sat()
                    || assets.is_empty() && !known_runes.contains_key(&(source.txid, source.vout))
                {
                    return Err("authorization.payment_not_proven".into());
                }
                let mut keys = Vec::new();
                let constraint = entry
                    .operations
                    .as_ref()
                    .and_then(|ops| ops.iter().find(|o| o.input_index == *index));
                if record.tap_scripts.is_empty() {
                    if mode == 3 {
                        return Err("authorization.keypath_single_unqualified".into());
                    }
                    let internal = record.tap_internal_key.ok_or("authorization.missing_key")?;
                    if ScriptBuf::new_p2tr(
                        &bitcoin::secp256k1::Secp256k1::verification_only(),
                        internal,
                        record.tap_merkle_root,
                    ) != prevout.script_pubkey
                    {
                        return Err("authorization.key_mismatch".into());
                    }
                    for form in ["raw", "bip86"] {
                        if let Ok(key) = self.resolve_authorization_key(
                            psbt,
                            *index,
                            &internal.to_string(),
                            form,
                            constraint.and_then(|o| o.derivation_path.as_deref()),
                            None,
                        ) {
                            keys.push((key, None));
                        }
                    }
                } else {
                    let mut leaves = BTreeSet::new();
                    for (_, version) in record.tap_scripts.values() {
                        if *version != bitcoin::taproot::LeafVersion::TapScript {
                            return Err("signing.unsupported_leaf".into());
                        }
                    }
                    for (script, version) in record.tap_scripts.values() {
                        leaves.insert(TapLeafHash::from_script(script, *version));
                    }
                    for hash in leaves {
                        let leaf = SaleLeaf::resolve(psbt, *index, hash)?;
                        let mandatory = leaf.mandatory_keys()?;
                        for key in &leaf.keys {
                            for form in ["raw", "bip86"] {
                                if !mandatory.contains(key) {
                                    continue;
                                }
                                if let Ok(owned) = self.resolve_authorization_key(
                                    psbt,
                                    *index,
                                    &key.to_string(),
                                    form,
                                    constraint.and_then(|o| o.derivation_path.as_deref()),
                                    Some(&hash.to_string()),
                                ) {
                                    keys.push((owned, Some(leaf.clone())));
                                }
                            }
                        }
                    }
                }
                if let Some(requested) = constraint.and_then(|o| o.public_key.as_ref()) {
                    keys.retain(|(k, _)| &k.public_key.to_string() == requested);
                }
                if keys.len() != 1 {
                    return Err("authorization.ambiguous_or_unowned_key".into());
                }
                let (key, leaf) = keys.remove(0);
                let address = self.authorization_key_address(&key)?;
                signing_address.clone_from(&address);
                conditions = leaf
                    .as_ref()
                    .map(SaleLeaf::conditions)
                    .transpose()?
                    .unwrap_or_default();
                let source_address =
                    bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "authorization.invalid_address")?
                        .to_string();
                if entry
                    .options
                    .signing_addresses
                    .iter()
                    .flatten()
                    .filter(|c| c.input_index == *index)
                    .any(|c| c.address != address && c.address != source_address)
                {
                    return Err("authorization.address_mismatch".into());
                }

                if constraint
                    .and_then(|o| o.address.as_ref())
                    .is_some_and(|a| {
                        a != &address
                            && bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                                .is_ok_and(|p| a != &p.to_string())
                    })
                {
                    return Err("authorization.address_mismatch".into());
                }
                working.inputs[*index].sighash_type =
                    Some(bitcoin::psbt::PsbtSighashType::from_u32(u32::from(mode)));
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: *index,
                    public_key: key.public_key.to_string(),
                    derivation_path: key.path.clone(),
                    address: bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "authorization.invalid_address")?
                        .to_string(),
                    outpoint: source.to_string(),
                    value_sats: prevout.value.to_sat(),
                    kind: "p2tr-partial-authorization".into(),
                    sighash: mode,
                    leaf_hash: leaf.as_ref().map(|l| l.hash.to_string()),
                    key_form: Some(key.key_form.clone()),
                });
                if let Some(leaf) = leaf {
                    scripts.push(PreparedSaleScript {
                        input_index: *index,
                        leaf,
                        operations: vec![(
                            key,
                            TapSighashType::from_consensus_u8(mode)
                                .map_err(|_| "authorization.invalid_sighash")?,
                        )],
                    });
                } else {
                    recovery = Some(recovery::PreparedRecovery {
                        key,
                        merkle_root: record.tap_merkle_root,
                        sighash: TapSighashType::from_consensus_u8(mode)
                            .map_err(|_| "authorization.invalid_sighash")?,
                    });
                }
            } else {
                if !self.owns_output_script(&prevout.script_pubkey) {
                    return Err("authorization.unowned_input".into());
                }
                standard.push(*index);
            }
            let owned_payment = commitment
                .committed_output_indices
                .iter()
                .filter_map(|i| psbt.unsigned_tx.output.get(*i))
                .filter(|o| self.owns_output_script(&o.script_pubkey))
                .try_fold(0u64, |sum, o| {
                    sum.checked_add(o.value.to_sat())
                        .ok_or("authorization.money_range")
                })?;
            facts.push(AuthorizedInputV1 {
                input_index: *index,
                outpoint: source.to_string(),
                value_sats: prevout.value.to_sat(),
                inscription_ids: assets.iter().map(|a| a.0.clone()).collect(),
                runes: known_runes
                    .get(&(source.txid, source.vout))
                    .into_iter()
                    .flatten()
                    .map(|(id, amount)| {
                        crate::ordinals::runes::RuneAmount::new(id.clone(), *amount)
                    })
                    .collect(),
                commitment,
                committed_owned_payment_sats: owned_payment,
                signing_address,
                conditions,
            });
        }
        // V3 (TRUC) is qualified only for exact ALL/DEFAULT authorizations where
        // every input and output is committed; partial (ACP) V3 stays refused.
        if psbt.unsigned_tx.version.0 == 3 && partial {
            return Err("signing.authorization_transaction_version_unqualified".into());
        }
        if !standard.is_empty() {
            self.selected_signing_inputs(&working, Some(&entry.options))?;
            working = decode_enriched(self, &working)?;
            entry.verify_prepared_operations(&working, &standard, self.network())?;
            for index in &standard {
                let keys = crate::psbt_batch::input_key_sources(&working, *index)?;
                if keys.len() != 1 {
                    return Err("authorization.ambiguous_or_unowned_key".into());
                }
                let (public_key, path) = keys[0].clone();
                let prev = working
                    .spend_utxo(*index)
                    .map_err(|_| "authorization.missing_prevout")?;
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: *index,
                    public_key,
                    derivation_path: path,
                    address: bitcoin::Address::from_script(&prev.script_pubkey, self.network())
                        .map_err(|_| "authorization.invalid_address")?
                        .to_string(),
                    outpoint: working.unsigned_tx.input[*index]
                        .previous_output
                        .to_string(),
                    value_sats: prev.value.to_sat(),
                    kind: if prev.script_pubkey.is_p2tr() {
                        "p2tr-key-path"
                    } else {
                        "ecdsa-key"
                    }
                    .into(),
                    sighash: mode(entry, &working, *index)?,
                    leaf_hash: None,
                    key_form: None,
                });
            }
        }
        let mut analysis = self.authorization_analysis(&working, known, known_runes)?;
        crate::ordinals::runes::annotate_analysis_runes(&mut analysis, rune_infos);
        for index in &indices {
            analysis.inputs[*index].is_mine = true;
        }
        if !analysis.new_inscriptions.is_empty() {
            return Err("authorization.asset_creation_unqualified".into());
        }
        match ordinals::Runestone::decipher(&working.unsigned_tx) {
            Some(_) if partial => {
                return Err("authorization.asset_creation_unqualified".into());
            }
            Some(ordinals::Artifact::Cenotaph(_)) => {
                return Err("authorization.asset_flow_unverified".into());
            }
            Some(ordinals::Artifact::Runestone(rs))
                if rs.etching.is_some()
                    || rs.mint.is_some()
                    || rs.edicts.len() > crate::ancestry::MAX_ANCESTOR_RUNE_EDICTS =>
            {
                return Err("authorization.asset_creation_unqualified".into());
            }
            None | Some(ordinals::Artifact::Runestone(_)) => {}
        }

        if partial {
            analysis.sat_flow_reliable = false;
            analysis.inscription_destinations.clear();
            analysis.inscriptions_burned.clear();
            analysis.new_inscriptions.clear();
            for output in &mut analysis.outputs {
                output.inscriptions.clear();
                output.runes.clear();
            }
            analysis.rune_actions = None;
            analysis.fee_sats = 0;
            analysis.fee_rate_sat_vb = None;
        } else {
            let inputs = money(
                (0..working.inputs.len()).map(|i| working.spend_utxo(i).unwrap().value.to_sat()),
            )?;
            let outputs = money(working.unsigned_tx.output.iter().map(|o| o.value.to_sat()))?;
            if inputs.checked_sub(outputs) != Some(analysis.fee_sats) {
                return Err("authorization.invalid_fee".into());
            }
            require_authorization_asset_flow(&analysis)?;
            // Preserve the entire source sat interval, not just an output of
            // the same size. Extra funding must not conceal split postage.
            for fact in &facts {
                if fact.inscription_ids.is_empty() {
                    continue;
                }
                let start = money(
                    (0..fact.input_index).map(|i| working.spend_utxo(i).unwrap().value.to_sat()),
                )?;
                let end = start
                    .checked_add(fact.value_sats)
                    .ok_or("authorization.money_range")?;
                let mut offset = 0u64;
                let contained = working.unsigned_tx.output.iter().any(|output| {
                    let output_start = offset;
                    offset += output.value.to_sat();
                    start >= output_start && end <= offset
                });
                if !contained {
                    return Err("authorization.carrier_not_preserved".into());
                }
            }
            if analysis.fee_sats > crate::builder::ABSURD_FEE_SATS {
                return Err("authorization.fee_unqualified".into());
            }
        }
        if partial {
            analysis.findings = vec![crate::review_facts::ReviewFindingV1::new(
                crate::review_facts::FindingCode::AnyoneCanPay,
                WarningLevel::Warn,
                Some(0),
            )];
            if operations.iter().any(|o| o.sighash & 3 == 3) {
                analysis
                    .findings
                    .push(crate::review_facts::ReviewFindingV1::new(
                        crate::review_facts::FindingCode::SighashSingle,
                        WarningLevel::Warn,
                        Some(0),
                    ));
            }
            analysis.warnings.clear();
            analysis.warning_level = WarningLevel::Warn;
        } else if analysis.warning_level != WarningLevel::Danger {
            analysis.warning_level = WarningLevel::Warn;
        }

        crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
        let authorization = SignatureAuthorizationFactsV1 {
            version: 1,
            unsigned_txid: working.unsigned_tx.compute_txid().to_string(),
            inputs: facts,
            owned_output_indices: working
                .unsigned_tx
                .output
                .iter()
                .enumerate()
                .filter_map(|(i, o)| self.owns_output_script(&o.script_pubkey).then_some(i))
                .collect(),
            asset_set_verified: true,
            future_fee_verified: !partial,
            asset_destination_verified: !partial,
            payment_exclusivity: if partial {
                "not-established"
            } else {
                "exact-transaction"
            }
            .into(),
        };
        if let Some(declaration) = &entry.sale {
            if declaration.miner_fee_sats != analysis.fee_sats
                || declaration.max_cardinal_contribution_sats != 0
                || declaration
                    .script_operations
                    .as_ref()
                    .is_some_and(|requested| {
                        requested.len() != operations.len()
                            || requested.iter().any(|r| {
                                !operations.iter().any(|o| {
                                    o.input_index == r.input_index
                                        && o.public_key == r.public_key
                                        && o.leaf_hash.as_deref() == Some(r.leaf_hash.as_str())
                                        && o.key_form.as_deref() == Some(r.key_form.as_str())
                                        && o.sighash == r.sighash
                                        && r.derivation_path
                                            .as_ref()
                                            .is_none_or(|p| p == &o.derivation_path)
                                })
                            })
                    })
            {
                return Err("authorization.declaration_mismatch".into());
            }

            let expected: BTreeSet<_> = authorization
                .inputs
                .iter()
                .flat_map(|f| f.inscription_ids.iter())
                .collect();
            if declaration.inscription_ids.iter().collect::<BTreeSet<_>>() != expected
                || declaration.payout.as_ref().is_some_and(|p| {
                    working
                        .unsigned_tx
                        .output
                        .get(p.output_index)
                        .is_none_or(|o| {
                            o.value.to_sat() != p.amount_sats
                                || !self.owns_output_script(&o.script_pubkey)
                        })
                })
            {
                return Err("authorization.declaration_mismatch".into());
            }
        }
        let plan = PsbtEntrySigningPlanV1 {
            id: entry.id.clone(),
            unsigned_txid: authorization.unsigned_txid.clone(),
            input_count: working.inputs.len(),
            operations: operations.clone(),
            finalize: entry.options.finalize,
            review_facts: {
                let mut facts = crate::review_facts::derive_review_facts(
                    &working,
                    &analysis,
                    &operations,
                    |s| self.owns_output_script(s),
                    false,
                );
                if facts.level == WarningLevel::Warn {
                    facts.reasons = vec![ReviewReasonV1::new(
                        if partial {
                            ReviewReasonCodeV1::PartialAuthorization
                        } else {
                            ReviewReasonCodeV1::AssetAuthorization
                        },
                        None,
                    )];
                }
                facts
            },
        };
        Ok((
            PreparedSaleEntry {
                psbt: working,
                standard_indices: standard,
                scripts,
                recovery,
            },
            plan,
            SignatureAuthorizationEntryV1 {
                id: entry.id.clone(),
                analysis,
                authorization,
            },
        ))
    }
    fn require_signature_authorization(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<&VerifiedAuthorizationBatch, String> {
        let proof = self
            .authorization_reviews
            .get(&request_hash(request)?)
            .ok_or("authorization.review_required")?;
        if !current(self, &proof.context, proof.observed_at) {
            return Err("authorization.stale_review".into());
        }
        Ok(proof)
    }
    pub fn signature_authorization_review_for_sources(
        &self,
        request: &PsbtBatchRequestV1,
        ord: &str,
        chain: &str,
    ) -> Result<SignatureAuthorizationBatchV1, String> {
        let proof = self.require_signature_authorization(request)?;
        if proof.sources_sha256 != sources(ord, chain) {
            return Err("authorization.stale_review".into());
        }
        Ok(proof.review.clone())
    }
    pub(crate) fn signature_authorization_binding(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<Option<String>, String> {
        if !self
            .authorization_reviews
            .contains_key(&request_hash(request)?)
        {
            return Ok(None);
        }
        Ok(Some(
            self.require_signature_authorization(request)?
                .review
                .review_id
                .clone(),
        ))
    }
    pub fn declared_sale_subrequest(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<Option<PsbtBatchRequestV1>, String> {
        let mut entries = Vec::new();
        for (i, entry) in request.entries.iter().enumerate() {
            if entry.sale.is_some() && self.signature_authorization_plan(request, i)?.is_none() {
                entries.push(entry.clone());
            }
        }
        Ok((!entries.is_empty()).then_some(PsbtBatchRequestV1 {
            version: 1,
            entries,
            review: None,
        }))
    }
    pub(crate) fn signature_authorization_plan(
        &self,
        request: &PsbtBatchRequestV1,
        index: usize,
    ) -> Result<Option<PsbtEntrySigningPlanV1>, String> {
        let present = self
            .authorization_reviews
            .contains_key(&request_hash(request)?);
        if !present && request.entries[index].sale.is_some() {
            return Ok(None);
        }
        if !self.authorization_candidates(request)?.contains(&index) {
            return Ok(None);
        }
        Ok(Some(
            self.require_signature_authorization(request)?
                .plans
                .get(&index)
                .ok_or("authorization.review_required")?
                .clone(),
        ))
    }
    pub(crate) fn signature_authorization_prepared(
        &self,
        request: &PsbtBatchRequestV1,
        index: usize,
    ) -> Result<Option<PreparedSaleEntry>, String> {
        let present = self
            .authorization_reviews
            .contains_key(&request_hash(request)?);
        if !present && request.entries[index].sale.is_some() {
            return Ok(None);
        }
        if !self.authorization_candidates(request)?.contains(&index) {
            return Ok(None);
        }
        Ok(Some(
            self.require_signature_authorization(request)?
                .prepared
                .get(&index)
                .ok_or("authorization.review_required")?
                .clone(),
        ))
    }
}
fn decode_enriched(wallet: &ZincWallet, psbt: &Psbt) -> Result<Psbt, String> {
    Psbt::deserialize(
        &STANDARD
            .decode(wallet.enrich_psbt_key_origins(&ZincWallet::encode_psbt_base64(psbt))?)
            .map_err(|_| "authorization.invalid_request")?,
    )
    .map_err(|_| "authorization.invalid_request".into())
}

#[cfg(test)]
mod tests;
