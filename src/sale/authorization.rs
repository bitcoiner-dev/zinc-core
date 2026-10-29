//! External PSBT authorization. Literal ancestry is evidence; it is not a
//! marketplace workflow, transaction order, or permission supplied by a site.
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
}
pub struct ResolvedAuthorizationReview {
    capture: AuthorizationReviewCapture,
    source: ResolvedSaleReview,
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
        Ok(ResolvedAuthorizationReview {
            capture: self,
            source,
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
            let indices = entry.effective_options()?.sign_inputs.unwrap_or_else(|| {
                (0..psbt.inputs.len())
                    .filter(|i| {
                        psbt.spend_utxo(*i)
                            .is_ok_and(|p| self.owns_output_script(&p.script_pubkey))
                    })
                    .collect()
            });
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
        if !matches!(self.kind, crate::WalletKind::Seed { .. }) || !fresh(self) {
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
        for index in &needed {
            let mut seen = BTreeSet::new();
            for (i, input) in psbts[*index].unsigned_tx.input.iter().enumerate() {
                if !seen.insert(input.previous_output) {
                    return Err("authorization.duplicate_input".into());
                }
                let output = psbts[*index]
                    .spend_utxo(i)
                    .map_err(|_| "authorization.missing_prevout")?
                    .clone();
                if !txids.contains_key(&input.previous_output.txid)
                    && roots
                        .insert(input.previous_output, output.clone())
                        .is_some_and(|old| old != output)
                {
                    return Err("authorization.parent_mismatch".into());
                }
            }
        }
        if roots.is_empty() || roots.len() > 32 {
            return Err("authorization.ancestry_limit".into());
        }
        let context = SaleContext {
            authority: ReviewAuthority::capture(self, false)?,
            state: state(self)?,
            chain_observed: self.chain_observed_at_unix,
            assets_observed: self.ordinals_observed_at_unix,
            height: self.chain_tip_height(),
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
        self.generic_review_captures
            .retain(|_, (_, at)| wasm_now_secs().saturating_sub(*at) <= 120);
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
        })
    }
    pub fn apply_signature_authorization_review(
        &mut self,
        resolved: ResolvedAuthorizationReview,
    ) -> Result<SignatureAuthorizationBatchV1, String> {
        let ResolvedAuthorizationReview { capture, source } = resolved;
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
        if !source.assets.outpoint_runes.is_empty() || !source.assets.rare_sat_outpoints.is_empty()
        {
            return Err("authorization.additional_assets_unsupported".into());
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
        if source
            .assets
            .protected_outpoints
            .iter()
            .any(|o| !known.contains_key(&(o.txid, o.vout)))
        {
            return Err("authorization.classification_unavailable".into());
        }
        for (outpoint, output) in &capture.source.roots {
            if self.owns_output_script(&output.script_pubkey)
                && (!self.signing_input_is_classified(outpoint)
                    || self.signing_input_has_runes(outpoint)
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
                    let analysis = self.authorization_analysis(parent, &known)?;
                    if !analysis.sat_flow_reliable
                        || !analysis.inscriptions_burned.is_empty()
                        || analysis.rune_actions.is_some()
                        || !analysis.new_inscriptions.is_empty()
                    {
                        return Err("authorization.asset_flow_unverified".into());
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
                if let Some(parent) =
                    source
                        .transactions
                        .get(&outpoint.txid)
                        .cloned()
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
            let (item, mut plan, mut review) =
                self.prepare_signature_authorization_entry(entry, &psbts[*position], &known)?;
            if !asset_set_verified {
                review.authorization.asset_set_verified = false;
                review.analysis.assets_verified = false;
                plan.review_facts.reasons.push(ReviewReasonV1::new(
                    ReviewReasonCodeV1::AssetsUnverified,
                    None,
                ));
            }
            for input in &mut review.analysis.inputs {
                input.confirmation = Some(
                    if ancestors.contains(
                        &input
                            .txid
                            .parse::<Txid>()
                            .map_err(|_| "authorization.parent_mismatch")?,
                    ) {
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
    ) -> Result<AnalysisResult, String> {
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
    ) -> Result<
        (
            PreparedSaleEntry,
            PsbtEntrySigningPlanV1,
            SignatureAuthorizationEntryV1,
        ),
        String,
    > {
        if psbt.unsigned_tx.version.0 == 3 {
            return Err("signing.authorization_transaction_version_unqualified".into());
        }
        let indices = entry
            .effective_options()?
            .sign_inputs
            .ok_or("authorization.explicit_selection_required")?;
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
                    || psbt.outputs.len() != 1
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
                let output = &psbt.unsigned_tx.output[0];
                if !self.owns_output_script(&output.script_pubkey)
                    || output.value.to_sat() < prevout.value.to_sat()
                    || mode != 0x81 && output.value == prevout.value
                    || assets.is_empty()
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
                commitment,
                committed_owned_payment_sats: owned_payment,
                signing_address,
                conditions,
            });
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
        let mut analysis = self.authorization_analysis(&working, known)?;
        for index in &indices {
            analysis.inputs[*index].is_mine = true;
        }
        if analysis.rune_actions.is_some() || !analysis.new_inscriptions.is_empty() {
            return Err("authorization.asset_creation_unqualified".into());
        }

        if partial {
            analysis.sat_flow_reliable = false;
            analysis.inscription_destinations.clear();
            analysis.inscriptions_burned.clear();
            analysis.new_inscriptions.clear();
            for output in &mut analysis.outputs {
                output.inscriptions.clear();
            }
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
            if !analysis.sat_flow_reliable || !analysis.inscriptions_burned.is_empty() {
                return Err("authorization.asset_flow_unverified".into());
            }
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
                facts.reasons = vec![ReviewReasonV1::new(
                    if partial {
                        ReviewReasonCodeV1::PartialAuthorization
                    } else {
                        ReviewReasonCodeV1::AssetAuthorization
                    },
                    None,
                )];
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
mod tests {
    use super::*;
    use crate::ordinals::client::ResolvedAssets;
    use crate::ordinals::Inscription;
    use bitcoin::{Transaction, TxOut};
    fn fixture(tweaked: bool) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
        let (wallet, mut request, assets) =
            crate::sale::tests::return_authorization_package(tweaked);
        for entry in &mut request.entries {
            if let Some(op) = entry
                .sale
                .as_ref()
                .and_then(|s| s.script_operations.as_ref())
                .and_then(|o| o.first())
            {
                entry.options.sighash = Some(op.sighash);
            }
            entry.sale = None;
        }
        (wallet, request, assets)
    }
    fn resolved(
        capture: AuthorizationReviewCapture,
        assets: Vec<Inscription>,
    ) -> ResolvedAuthorizationReview {
        let transactions = capture
            .psbts
            .iter()
            .flat_map(|p| p.inputs.iter().filter_map(|i| i.non_witness_utxo.clone()))
            .filter(|t| {
                capture
                    .source
                    .roots
                    .keys()
                    .any(|o| o.txid == t.compute_txid())
            })
            .map(|t| (t.compute_txid(), t))
            .collect();
        let source = ResolvedSaleReview {
            capture: SaleReviewCapture {
                context: capture.source.context.clone(),
                request: capture.source.request.clone(),
                psbts: capture.source.psbts.clone(),
                roots: capture.source.roots.clone(),
                network: capture.source.network,
            },
            transactions,
            assets: ResolvedAssets {
                protected_outpoints: assets.iter().map(|a| a.satpoint.outpoint).collect(),
                inscriptions: assets,
                ..Default::default()
            },
            observed_at: wasm_now_secs(),
            sources_sha256: sources("https://ord.test", "https://chain.test"),
            resolved_height: capture.source.context.height,
        };
        ResolvedAuthorizationReview { capture, source }
    }
    fn prepare(
        wallet: &mut ZincWallet,
        request: &PsbtBatchRequestV1,
        assets: Vec<Inscription>,
    ) -> Result<SignatureAuthorizationBatchV1, String> {
        let capture = wallet.capture_signature_authorization_review(request)?;
        wallet.apply_signature_authorization_review(resolved(capture, assets))
    }
    fn with_foreign_anchor(request: &mut PsbtBatchRequestV1) {
        use bitcoin::{absolute, transaction, Amount, OutPoint, TxIn, Witness};
        let mut parent = decode(&request.entries[0]).unwrap();
        let script = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(330),
                script_pubkey: script.clone(),
            }],
        };
        parent.unsigned_tx.input.push(TxIn {
            previous_output: OutPoint::new(funding.compute_txid(), 0),
            ..parent.unsigned_tx.input[0].clone()
        });
        parent.inputs.push(bitcoin::psbt::Input {
            witness_utxo: Some(funding.output[0].clone()),
            non_witness_utxo: Some(funding),
            ..Default::default()
        });
        parent.unsigned_tx.output.push(TxOut {
            value: Amount::from_sat(309),
            script_pubkey: script,
        });
        parent.outputs.push(Default::default());
        request.entries[0].psbt = ZincWallet::encode_psbt_base64(&parent);
        for entry in request.entries.iter_mut().skip(1) {
            let mut child = decode(entry).unwrap();
            child.unsigned_tx.input[0].previous_output.txid = parent.unsigned_tx.compute_txid();
            child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
            entry.psbt = ZincWallet::encode_psbt_base64(&child);
        }
    }
    #[test]
    fn foreign_anchor_authorizes_only_the_exact_existing_carrier_without_cleanliness_claims() {
        let (mut wallet, mut request, assets) = fixture(true);
        with_foreign_anchor(&mut request);
        let before = request.clone();
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert!(review.entries[0].authorization.asset_set_verified);
        for entry in &review.entries[1..] {
            assert!(!entry.authorization.asset_set_verified);
            assert!(!entry.analysis.assets_verified);
            assert!(!entry.authorization.asset_destination_verified);
            assert!(!entry.authorization.future_fee_verified);
            assert_eq!(entry.authorization.payment_exclusivity, "not-established");
            assert_eq!(entry.analysis.warning_level, WarningLevel::Warn);
        }
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert!(plan.entries[1]
            .review_facts
            .reasons
            .iter()
            .any(|r| r.code == ReviewReasonCodeV1::AssetsUnverified));
        request.review = Some(plan.review_binding());
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        for (original, result) in before.entries.iter().zip(signed) {
            assert_eq!(
                decode(original).unwrap().unsigned_tx,
                Psbt::deserialize(&STANDARD.decode(result.psbt).unwrap())
                    .unwrap()
                    .unsigned_tx
            );
        }
        let new_carrier = decode(&before.entries[1]).unwrap().unsigned_tx.input[0].previous_output;
        assert!(!wallet.signing_input_is_classified(&new_carrier));
    }
    #[test]
    fn foreign_anchor_evidence_is_independent_of_caller_order() {
        let (mut wallet, mut request, assets) = fixture(true);
        with_foreign_anchor(&mut request);
        request.entries.reverse();
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(
            review
                .entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["return", "sale", "setup"]
        );
        assert!(!review.entries[0].authorization.asset_set_verified);
        wallet.preflight_psbt_batch_plan(&request).unwrap();
    }
    #[test]
    fn foreign_anchor_does_not_authorize_mixed_replaced_or_split_carriers() {
        for mutation in 0..3 {
            let (mut wallet, mut request, assets) = fixture(true);
            with_foreign_anchor(&mut request);
            let mut parent = decode(&request.entries[0]).unwrap();
            match mutation {
                0 => {
                    parent.unsigned_tx.input.swap(0, 1);
                    parent.inputs.swap(0, 1);
                }
                1 => {
                    parent.unsigned_tx.output[0].value += bitcoin::Amount::from_sat(1);
                    parent.unsigned_tx.output[1].value -= bitcoin::Amount::from_sat(1);
                }
                2 => {
                    parent.inputs[1]
                        .witness_utxo
                        .as_mut()
                        .unwrap()
                        .script_pubkey = wallet.peek_taproot_address(1).script_pubkey();
                }
                _ => unreachable!(),
            }
            request.entries[0].psbt = ZincWallet::encode_psbt_base64(&parent);
            for entry in request.entries.iter_mut().skip(1) {
                let mut child = decode(entry).unwrap();
                child.unsigned_tx.input[0].previous_output.txid = parent.unsigned_tx.compute_txid();
                child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
                child.inputs[0].witness_utxo = Some(parent.unsigned_tx.output[0].clone());
                entry.psbt = ZincWallet::encode_psbt_base64(&child);
            }
            assert!(
                prepare(&mut wallet, &request, assets).is_err(),
                "mutation {mutation}"
            );
            assert!(wallet.sign_psbt_batch(&request).is_err());
        }
    }
    #[test]
    fn committed_payment_may_use_any_independently_owned_payment_branch() {
        use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder};
        for payment_type in [
            PaymentAddressType::NativeSegwit,
            PaymentAddressType::NestedSegwit,
        ] {
            let (mut wallet, mut request, assets) = fixture(true);
            // Same existing public fixture seed; only add its payment branch.
            let mut dual =
                WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
                    .with_scheme(AddressScheme::Dual)
                    .with_payment_address_type(payment_type)
                    .build()
                    .unwrap();
            let address = dual
                .payment_wallet
                .as_mut()
                .unwrap()
                .reveal_next_address(bdk_wallet::KeychainKind::External)
                .address;
            wallet.payment_wallet = dual.payment_wallet;
            wallet.signing_layout = dual.signing_layout;
            wallet.scheme = AddressScheme::Dual;
            wallet.payment_address_type = payment_type;
            with_foreign_anchor(&mut request);
            let mut sale = decode(&request.entries[1]).unwrap();
            sale.unsigned_tx.output[0].script_pubkey = address.script_pubkey();
            request.entries[1].psbt = ZincWallet::encode_psbt_base64(&sale);
            let review = prepare(&mut wallet, &request, assets).unwrap();
            assert_eq!(review.entries[1].authorization.owned_output_indices, [0]);
            assert_eq!(
                review.entries[1].authorization.inputs[0].committed_owned_payment_sats,
                sale.unsigned_tx.output[0].value.to_sat()
            );
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            request.review = Some(plan.review_binding());
            assert_eq!(wallet.sign_psbt_batch(&request).unwrap().len(), 3);
        }
    }

    #[test]
    fn foreign_anchor_never_authorizes_ordinary_spending_of_uncertain_descendants() {
        let (mut wallet, mut request, assets) = fixture(true);
        with_foreign_anchor(&mut request);
        let mut child = decode(&request.entries[1]).unwrap();
        child.inputs[0].sighash_type = Some(bitcoin::TapSighashType::All.into());
        request.entries[1].options.sighash = Some(1);
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&child);
        // Force the entry through the authorization feature with an optional
        // cross-check; it must not become an ordinary spendability exception.
        request.entries[1].sale = crate::sale::tests::return_authorization_package(true)
            .1
            .entries[1]
            .sale
            .clone();
        request.entries[1].sale.as_mut().unwrap().package = None;
        // The ordinary entry is intentionally not borrowed into authorization;
        // its normal preflight must still refuse the uncertain input.
        prepare(&mut wallet, &request, assets).unwrap();
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
    #[test]
    fn declaration_free_authorization_preserves_transactions_and_has_no_workflow_claim() {
        for tweaked in [false, true] {
            let (mut wallet, mut request, assets) = fixture(tweaked);
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            let review = prepare(&mut wallet, &request, assets).unwrap();
            assert_eq!(review.entries.len(), 3);
            assert!(review
                .entries
                .iter()
                .all(|e| e.analysis.warning_level != WarningLevel::Safe));
            assert!(!serde_json::to_string(&review)
                .unwrap()
                .contains("action_semantics"));
            for entry in &review.entries {
                if entry.id != "setup" {
                    assert!(!entry.authorization.asset_destination_verified);
                    assert_eq!(entry.authorization.payment_exclusivity, "not-established");
                }
            }
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(
                plan.entries[1].operations[0].kind,
                "p2tr-partial-authorization"
            );
            request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
                request_sha256: plan.request_sha256,
                state_sha256: plan.state_sha256,
            });
            let signed = wallet.sign_psbt_batch(&request).unwrap();
            for (original, result) in request.entries.iter().zip(signed) {
                let before = decode(original).unwrap();
                let after = Psbt::deserialize(&STANDARD.decode(result.psbt).unwrap()).unwrap();
                assert_eq!(before.unsigned_tx, after.unsigned_tx);
                assert_eq!(before.outputs, after.outputs);
            }
        }
    }
    #[test]
    fn literal_ancestry_and_results_do_not_require_caller_transaction_order() {
        let (mut wallet, mut request, assets) = fixture(true);
        request.entries.reverse();
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(
            review
                .entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["return", "sale", "setup"]
        );
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(plan.entries[0].id, "return");
    }
    #[test]
    fn missing_forged_old_or_changed_review_never_authorizes_weak_signing() {
        let (mut wallet, mut request, assets) = fixture(true);
        assert!(wallet.sign_psbt_batch(&request).is_err());
        let old = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        let fresh = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        assert!(wallet
            .apply_signature_authorization_review(resolved(old, assets.clone()))
            .is_err());
        wallet
            .apply_signature_authorization_review(resolved(fresh, assets.clone()))
            .unwrap();
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
            request_sha256: plan.request_sha256,
            state_sha256: plan.state_sha256,
        });
        prepare(&mut wallet, &request, assets).unwrap();
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    }
    #[test]
    fn zero_foreign_partial_payment_missing_assets_and_unselected_keys_are_refused() {
        for mutation in 0..7 {
            let (mut wallet, mut request, mut assets) = fixture(true);
            let mut p = decode(&request.entries[1]).unwrap();
            match mutation {
                0 => p.unsigned_tx.output[0].value = bitcoin::Amount::ZERO,
                1 => p.unsigned_tx.output[0].script_pubkey = ScriptBuf::new(),
                2 => p.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(19_999),
                3 => {
                    assets.clear();
                }
                4 => {
                    p.inputs[0].tap_scripts.clear();
                    p.inputs[0].tap_internal_key = None;
                }
                5 => request.entries[1].options.finalize = true,
                6 => request.entries[1].options.sighash = Some(2),
                _ => unreachable!(),
            }
            request.entries[1].psbt = ZincWallet::encode_psbt_base64(&p);
            assert!(
                prepare(&mut wallet, &request, assets).is_err(),
                "mutation {mutation}"
            );
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        }
    }

    #[test]
    fn confirmed_standalone_script_and_keypath_authorizations_need_no_siblings_or_declarations() {
        for position in [1, 2] {
            let (mut wallet, mut request, mut assets) = fixture(true);
            let p = decode(&request.entries[position]).unwrap();
            let source = p.unsigned_tx.input[0].previous_output;
            for asset in &mut assets {
                asset.satpoint.outpoint = source;
            }
            request.entries = vec![request.entries[position].clone()];
            let review = prepare(&mut wallet, &request, assets).unwrap();
            assert_eq!(review.entries.len(), 1);
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
                request_sha256: plan.request_sha256,
                state_sha256: plan.state_sha256,
            });
            assert_eq!(wallet.sign_psbt_batch(&request).unwrap().len(), 1);
        }
    }

    #[test]
    fn ordinary_entry_in_a_mixed_batch_keeps_its_normal_policy_and_order() {
        use crate::builder::AddressScheme;
        let (mut wallet, mut request, assets) = fixture(true);
        let (_, roots, _) = crate::tests::scoped_signing::setup(AddressScheme::Unified);
        let value = roots.spend_utxo(2).unwrap().value.to_sat();
        let mut ordinary = Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![roots.unsigned_tx.input[2].clone()],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(value - 1_000),
                script_pubkey: wallet.peek_taproot_address(5).script_pubkey(),
            }],
        })
        .unwrap();
        ordinary.inputs[0] = roots.inputs[2].clone();
        ordinary.inputs[0].tap_key_sig = None;
        ordinary.inputs[0].sighash_type = None;
        let mut entry = request.entries[0].clone();
        entry.id = "ordinary".into();
        entry.psbt = ZincWallet::encode_psbt_base64(&ordinary);
        entry.options.sighash = None;
        request.entries.insert(1, entry);
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(review.entries.len(), 3);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(plan.entries[1].id, "ordinary");
        assert!(plan.entries[1]
            .operations
            .iter()
            .all(|o| [0, 1].contains(&o.sighash)));
        request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
            request_sha256: plan.request_sha256,
            state_sha256: plan.state_sha256,
        });
        let results = wallet.sign_psbt_batch(&request).unwrap();
        assert_eq!(results[1].id, "ordinary");
    }

    #[test]
    fn optional_declarations_are_cross_checks_not_authority() {
        for mutation in 0..3 {
            let (mut wallet, mut request, assets) = fixture(true);
            let (_, declared, _) = crate::sale::tests::return_authorization_package(true);
            let mut claim = declared.entries[1].sale.clone().unwrap();
            claim.package = None;
            if mutation == 1 {
                claim.inscription_ids.pop();
            }
            if mutation == 2 {
                claim.payout.as_mut().unwrap().amount_sats -= 1;
            }
            request.entries[1].sale = Some(claim);
            let result = prepare(&mut wallet, &request, assets);
            assert_eq!(result.is_ok(), mutation == 0, "mutation {mutation}");
        }
    }

    #[test]
    fn full_carrier_intervals_and_explicit_standard_modes_are_enforced() {
        for split in [false, true] {
            let (mut wallet, mut request, assets) = fixture(true);
            request.entries.truncate(1);
            request.entries[0].options.sighash = Some(1);
            let mut p = decode(&request.entries[0]).unwrap();
            if split {
                let mut first = p.unsigned_tx.output[0].clone();
                first.value = bitcoin::Amount::from_sat(1);
                p.unsigned_tx.output[0].value -= first.value;
                p.unsigned_tx.output.insert(0, first);
                p.outputs.insert(0, Default::default());
            }
            request.entries[0].psbt = ZincWallet::encode_psbt_base64(&p);
            let result = prepare(&mut wallet, &request, assets);
            if split {
                assert!(result.is_err());
                continue;
            }
            result.unwrap();
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(plan.entries[0].operations[0].sighash, 1);
            request.review = Some(plan.review_binding());
            let signed = wallet.sign_psbt_batch(&request).unwrap();
            let p = Psbt::deserialize(&STANDARD.decode(&signed[0].psbt).unwrap()).unwrap();
            assert_eq!(
                p.inputs[0].tap_key_sig.unwrap().sighash_type,
                TapSighashType::All
            );
        }
    }
    #[test]
    fn sources_shapes_and_metadata_cannot_expand_authority() {
        for mutation in 0..9 {
            let (mut wallet, mut request, assets) = fixture(true);
            let mut p = decode(&request.entries[1]).unwrap();
            match mutation {
                0 => {
                    p.unsigned_tx.version = bitcoin::transaction::Version(3);
                }
                1 => {
                    p.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(1));
                }
                2 => {
                    request.entries[1].operations =
                        Some(vec![crate::psbt_batch::PsbtSigningOperationV1 {
                            input_index: 0,
                            address: Some("wrong-account".into()),
                            public_key: None,
                            derivation_path: None,
                        }]);
                }
                3 => {
                    let mut output = p.unsigned_tx.output[0].clone();
                    output.value = bitcoin::Amount::ZERO;
                    p.unsigned_tx.output.push(output);
                    p.outputs.push(Default::default());
                }
                4 => {
                    p.inputs[0].final_script_witness = Some(bitcoin::Witness::new());
                }
                5 => {
                    request.entries[1].options.sighash = Some(0x82);
                }
                6 => {
                    p.inputs[0].tap_key_origins.clear();
                    p.inputs[0].tap_scripts.clear();
                    p.inputs[0].tap_internal_key = None;
                }
                8 => {
                    request.entries[1].options.sighash = Some(3);
                    p.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(3));
                }
                7 => {
                    request.entries.push(request.entries[1].clone());
                    request.entries.last_mut().unwrap().id = "duplicate-tx".into();
                }
                _ => unreachable!(),
            }
            request.entries[1].psbt = ZincWallet::encode_psbt_base64(&p);
            assert!(
                prepare(&mut wallet, &request, assets).is_err(),
                "mutation {mutation}"
            );
            assert!(wallet.sign_psbt_batch(&request).is_err());
        }
    }

    #[test]
    #[ignore = "Explicit public synthetic review fixture export; fresh path required"]
    fn export_declaration_free_review_fixture() {
        use std::io::Write;
        let (mut wallet, mut request, assets) = fixture(true);
        if std::env::var_os("ZINC_AUTHORIZATION_FOREIGN_ANCHOR").is_some() {
            with_foreign_anchor(&mut request);
        }
        let review = prepare(&mut wallet, &request, assets).unwrap();
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(plan.review_binding());
        let payload = serde_json::json!({"request":request,"review":review,"plan":plan});
        let path = std::env::var("ZINC_AUTHORIZATION_FIXTURE_OUTPUT").expect("fresh output path");
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        out.write_all(serde_json::to_string_pretty(&payload).unwrap().as_bytes())
            .unwrap();
    }

    #[test]
    fn freshness_source_binding_account_changes_and_hardware_still_refuse() {
        for mutation in 0..4 {
            let (mut wallet, request, assets) = fixture(true);
            if mutation == 3 {
                crate::review_authority::use_hardware_profile(&mut wallet);
                assert!(wallet
                    .capture_signature_authorization_review(&request)
                    .is_err());
                continue;
            }
            prepare(&mut wallet, &request, assets).unwrap();
            match mutation {
                0 => {
                    wallet.chain_observed_at_unix = Some(wasm_now_secs().saturating_sub(121));
                    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
                }
                1 => assert!(wallet
                    .signature_authorization_review_for_sources(
                        &request,
                        "https://other.test",
                        "https://chain.test"
                    )
                    .is_err()),
                2 => {
                    wallet.account_index += 1;
                    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
                }
                _ => unreachable!(),
            }
        }
    }
}
