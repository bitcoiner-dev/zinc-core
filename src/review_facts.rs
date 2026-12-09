//! Core-issued presentation facts. These do not alter signing eligibility.
//! Derivation consumes the actual prepared PSBT, authenticated analysis and
//! exact operations; neither captions nor caller-supplied review facts enter it.
use crate::ordinals::shield::{AnalysisResult, WarningLevel};
use crate::psbt_batch::ResolvedPsbtOperationV1;
use bitcoin::Psbt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Direct parent observation, not an asset or signing guarantee. A supplied
/// unpublished body has zero confirmations. Failed or unperformed observations
/// stay Unknown; an explicit backend absence may be shown as Unconfirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputConfirmationStatus {
    Confirmed,
    Unconfirmed,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputConfirmationV1 {
    pub input_index: usize,
    pub txid: String,
    pub status: InputConfirmationStatus,
}

/// Named, already-indexed inscription or rune delivery is proven; alternative
/// ancestor witnesses may still add co-assets. This is display evidence, not a
/// host constructor for signing or clean-output authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnconfirmedDeliveryV1 {
    pub version: u8,
    pub ancestor_txids: Vec<String>,
    pub inscription_ids: Vec<String>,
    /// Exact rune amounts proven to land in owned `vault_wallet` outputs.
    /// Omitted when empty so inscription-only v1 payloads stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runes: Vec<crate::ordinals::runes::RuneAmount>,
    pub incomplete_output_classification: bool,
}
impl UnconfirmedDeliveryV1 {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let hash = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        };
        if self.version != 1
            || !self.incomplete_output_classification
            || self.ancestor_txids.is_empty()
            || self.ancestor_txids.len() > 25
            || (self.inscription_ids.is_empty() && self.runes.is_empty())
            || self.inscription_ids.len() > 128
            || self.runes.len() > 128
            || self.ancestor_txids.iter().any(|id| !hash(id))
            || self.ancestor_txids.iter().collect::<HashSet<_>>().len() != self.ancestor_txids.len()
            || self.inscription_ids.iter().collect::<HashSet<_>>().len()
                != self.inscription_ids.len()
            || self.inscription_ids.iter().any(|id| {
                id.split_once('i').is_none_or(|(txid, index)| {
                    !hash(txid)
                        || index
                            .parse::<u32>()
                            .ok()
                            .is_none_or(|n| n.to_string() != index)
                })
            })
            || self
                .runes
                .iter()
                .map(|r| r.rune_id.as_str())
                .collect::<HashSet<_>>()
                .len()
                != self.runes.len()
            || self.runes.iter().any(|r| {
                r.name.is_some()
                    || r.divisibility.is_some()
                    || r.symbol.is_some()
                    || r.rune_id
                        .parse::<ordinals::RuneId>()
                        .ok()
                        .is_none_or(|parsed| {
                            parsed == ordinals::RuneId::default() || parsed.to_string() != r.rune_id
                        })
                    || r.amount
                        .parse::<u128>()
                        .ok()
                        .is_none_or(|n| n == 0 || n.to_string() != r.amount)
            })
        {
            return Err("review.invalid_unconfirmed_delivery".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    AnyoneCanPay,
    SighashNone,
    SighashSingle,
    PostageChanged,
    LargePostage,
    InscriptionBurn,
    PartialScope,
    UnknownInputValue,
    ValueOverflow,
    UnverifiedDestinations,
    AssetsUnverified,
    RuneFlow,
    RareSatMovement,
    RareSatBurn,
    RuneDefaultExternal,
    RuneDefaultTransfer,
    NonTaprootDestination,
    ZeroFee,
    ExcessiveFee,
    DustOutput,
    TrailingPsbtData,
    UnconfirmedAncestry,
    ForeignInputsUnverified,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFindingV1 {
    pub code: FindingCode,
    pub severity: WarningLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_index: Option<usize>,
}
impl ReviewFindingV1 {
    pub(crate) fn new(
        code: FindingCode,
        severity: WarningLevel,
        input_index: Option<usize>,
    ) -> Self {
        Self {
            code,
            severity,
            input_index,
        }
    }
}
/// Why Core did not rate a review routine. Present exactly when `level` is
/// `Warn`, so a host never has to show an unexplained caution. Findings keep
/// the specifics; `caution_findings` points the host at them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewReasonCodeV1 {
    /// Inscription and rune data behind the analysis was not verified.
    AssetsUnverified,
    /// Some prevout value is unknown, so asset positions cannot be traced.
    SatFlowUnreliable,
    /// The PSBT and its analysis disagree (counts, order, values or fee).
    StructureInconsistent,
    /// The wallet is not asked to sign anything.
    NoWalletSignatures,
    /// One or more findings carry their own caution.
    CautionFindings,
    /// A wallet signature does not commit to the whole transaction.
    PartialCommitment,
    /// Explicit named-carrier disposal for a committed wallet payment.
    ConditionalSale,
    /// Explicit carrier disposal for a committed owned BTC return.
    ConditionalRecovery,
    PartialAuthorization,
    AssetAuthorization,
    /// A wallet signature is requested for an input the wallet does not own.
    SignsUnownedInput,
    /// Another party's declared signature mode is not one Core recognizes.
    ForeignSignatureUnverified,
    /// The wallet's own inscriptions, runes or rare sats move.
    WalletAssetsMove,
    /// The transaction creates inscriptions, etches or mints runes.
    AssetCreation,
    /// Incoming assets do not land wholly and verifiably in wallet outputs.
    IncomingAssetsUnverified,
    /// Another party can still change what this input's spend commits to.
    UnboundInput,
    /// Named delivery is proven but ancestor witnesses may add other assets.
    UnconfirmedAncestry,
    ForeignInputsUnverified,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewReasonV1 {
    pub code: ReviewReasonCodeV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_index: Option<usize>,
}
impl ReviewReasonV1 {
    pub(crate) fn new(code: ReviewReasonCodeV1, input_index: Option<usize>) -> Self {
        Self { code, input_index }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncomingPostageAllocationV1 {
    pub output_value_sats: u64,
    pub from_wallet_sats: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFactsV1 {
    pub version: u8,
    pub level: WarningLevel,
    pub informational_only: bool,
    pub findings: Vec<ReviewFindingV1>,
    /// Owned outputs receiving incoming inscriptions or runes, with the sats
    /// the wallet itself put into each. Rune amounts per output stay in the
    /// analysis (`outputs[vout].runes`).
    pub incoming_postage_allocations: Option<BTreeMap<u32, IncomingPostageAllocationV1>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ReviewReasonV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_delivery: Option<UnconfirmedDeliveryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_confirmations: Vec<InputConfirmationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_bound: Option<crate::bounded_review::WalletBoundV1>,
}
impl ReviewFactsV1 {
    pub(crate) fn validate(&self, inputs: usize) -> Result<(), String> {
        if let Some(bound) = &self.wallet_bound {
            bound.validate(inputs)?;
            if self.level == WarningLevel::Safe
                || self.informational_only
                || self.unconfirmed_delivery.is_some()
                || !self.findings.iter().any(|f| {
                    f.code == FindingCode::ForeignInputsUnverified
                        && f.severity != WarningLevel::Safe
                })
            {
                return Err("review.invalid_facts".into());
            }
        } else if self
            .findings
            .iter()
            .any(|f| f.code == FindingCode::ForeignInputsUnverified)
        {
            return Err("review.invalid_facts".into());
        }
        let mut seen = HashSet::new();
        if self.input_confirmations.len() > inputs
            || self.input_confirmations.iter().any(|row| {
                row.input_index >= inputs
                    || !seen.insert(row.input_index)
                    || row.txid.len() != 64
                    || !row
                        .txid
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            })
        {
            return Err("review.invalid_facts".into());
        }
        if let Some(delivery) = &self.unconfirmed_delivery {
            delivery.validate()?;
            if self.level == WarningLevel::Safe
                || self.informational_only
                || (self.level == WarningLevel::Warn
                    && !self
                        .reasons
                        .iter()
                        .any(|r| r.code == ReviewReasonCodeV1::UnconfirmedAncestry))
                || !self
                    .findings
                    .iter()
                    .any(|f| f.code == FindingCode::UnconfirmedAncestry)
            {
                return Err("review.invalid_facts".into());
            }
        } else if self
            .findings
            .iter()
            .any(|f| f.code == FindingCode::UnconfirmedAncestry)
            || self
                .reasons
                .iter()
                .any(|r| r.code == ReviewReasonCodeV1::UnconfirmedAncestry)
        {
            return Err("review.invalid_facts".into());
        }
        if self.reasons.len() > 64
            || self
                .reasons
                .iter()
                .any(|r| r.input_index.is_some_and(|i| i >= inputs))
            // Derivation names a reason for every Warn (tested), but a plan
            // from a Core that predates reasons still validates; reasons on
            // any other level never do.
            || (self.level != WarningLevel::Warn && !self.reasons.is_empty())
        {
            return Err("review.invalid_facts".into());
        }
        if self.version != 1
            || self
                .incoming_postage_allocations
                .as_ref()
                .is_some_and(|allocations| {
                    allocations.is_empty()
                        || allocations.len() > 256
                        || allocations.iter().any(|(vout, a)| {
                            *vout > 255
                                || a.output_value_sats > 2_100_000_000_000_000
                                || a.from_wallet_sats > a.output_value_sats
                        })
                })
            || self.findings.len() > 4096
            || self
                .findings
                .iter()
                .any(|f| f.input_index.is_some_and(|i| i >= inputs))
            || (self.informational_only != self.incoming_postage_allocations.is_some())
            || (self.informational_only && self.level != WarningLevel::Safe)
            || (self.level == WarningLevel::Safe
                && !self.informational_only
                && !self.findings.is_empty())
            || self
                .findings
                .iter()
                .any(|f| f.severity == WarningLevel::Danger && self.level != WarningLevel::Danger)
        {
            return Err("review.invalid_facts".into());
        }
        Ok(())
    }
}

/// The maintained PSBT reader accepts a valid prefix. Preserve the former host
/// caution for ignored suffix bytes without changing existing signer eligibility.
pub(crate) fn apply_encoding_findings(
    analysis: &mut AnalysisResult,
    encoded: &str,
) -> Result<(), String> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| "Invalid PSBT base64")?;
    let mut remaining = bytes.as_slice();
    Psbt::deserialize_from_reader(&mut remaining).map_err(|_| "Invalid PSBT")?;
    if !remaining.is_empty()
        && !analysis
            .findings
            .iter()
            .any(|f| f.code == FindingCode::TrailingPsbtData)
    {
        analysis.findings.push(ReviewFindingV1::new(
            FindingCode::TrailingPsbtData,
            WarningLevel::Warn,
            None,
        ));
    }
    Ok(())
}

pub(crate) fn derive_review_facts(
    psbt: &Psbt,
    analysis: &AnalysisResult,
    operations: &[ResolvedPsbtOperationV1],
    owns_output: impl Fn(&bitcoin::ScriptBuf) -> bool,
    constrained_sale: bool,
) -> ReviewFactsV1 {
    use ReviewReasonCodeV1 as R;
    let mut facts = ReviewFactsV1 {
        version: 1,
        level: WarningLevel::Warn,
        informational_only: false,
        findings: analysis.findings.clone(),
        incoming_postage_allocations: None,
        reasons: Vec::new(),
        unconfirmed_delivery: analysis.unconfirmed_delivery.clone(),
        wallet_bound: analysis.wallet_bound.clone(),
        input_confirmations: analysis
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(input_index, input)| {
                input.confirmation.map(|status| InputConfirmationV1 {
                    input_index,
                    txid: input.txid.clone(),
                    status,
                })
            })
            .collect(),
    };
    if analysis.warning_level == WarningLevel::Danger
        || analysis
            .findings
            .iter()
            .any(|f| f.severity == WarningLevel::Danger)
        || !analysis.inscriptions_burned.is_empty()
        || !analysis.rare_sats_burned.is_empty()
        || analysis
            .rune_actions
            .as_ref()
            .is_some_and(|a| a.is_cenotaph || !a.burned.is_empty())
    {
        facts.level = WarningLevel::Danger;
        return facts;
    }
    if analysis.wallet_bound.is_some() {
        facts.reasons = vec![ReviewReasonV1::new(R::ForeignInputsUnverified, None)];
        return facts;
    }
    let mut reasons = Vec::new();
    let reason = |code| ReviewReasonV1::new(code, None);
    let totals = analysis
        .inputs
        .iter()
        .try_fold(0u64, |sum, i| sum.checked_add(i.value))
        .zip(
            analysis
                .outputs
                .iter()
                .try_fold(0u64, |sum, o| sum.checked_add(o.value)),
        );
    if !analysis.assets_verified {
        reasons.push(reason(if analysis.unconfirmed_delivery.is_some() {
            R::UnconfirmedAncestry
        } else {
            R::AssetsUnverified
        }));
    }
    if !analysis.sat_flow_reliable {
        reasons.push(reason(R::SatFlowUnreliable));
    }
    if operations.is_empty() {
        reasons.push(reason(R::NoWalletSignatures));
    }
    // An unreliable sat flow suppresses the fee, so the totals cannot agree;
    // that is already named above and is not a separate inconsistency.
    if psbt.inputs.len() != analysis.inputs.len()
        || psbt.outputs.len() != analysis.outputs.len()
        || (analysis.sat_flow_reliable
            && totals.is_none_or(|(i, o)| i.checked_sub(o) != Some(analysis.fee_sats)))
        || analysis
            .inputs
            .iter()
            .any(|i| i.value == 0 || i.value > 2_100_000_000_000_000)
        || analysis
            .outputs
            .iter()
            .enumerate()
            .any(|(i, o)| o.vout as usize != i || o.value > 2_100_000_000_000_000)
        || analysis
            .findings
            .iter()
            .any(|f| f.input_index.is_some_and(|i| i >= psbt.inputs.len()))
    {
        reasons.push(reason(R::StructureInconsistent));
    }
    // Zero fee and dust carry their own findings (`zero_fee`, `dust_output`).
    if !reasons.is_empty()
        || analysis.fee_sats == 0
        || analysis
            .outputs
            .iter()
            .any(|o| o.is_dust && !o.is_op_return)
    {
        if analysis
            .findings
            .iter()
            .any(|f| f.severity == WarningLevel::Warn)
        {
            reasons.push(reason(R::CautionFindings));
        }
        return finish(facts, reasons);
    }
    let selected_all = operations.iter().all(|o| [0, 1].contains(&o.sighash));
    let selected_owned = operations.iter().all(|o| {
        analysis
            .inputs
            .get(o.input_index)
            .is_some_and(|i| i.is_mine)
    });
    let modes: Vec<_> = psbt
        .inputs
        .iter()
        .map(|i| i.sighash_type.map(bitcoin::psbt::PsbtSighashType::to_u32))
        .collect();
    let wallet_assets_move = analysis.inputs.iter().any(|i| {
        i.is_mine && (!i.inscriptions.is_empty() || !i.runes.is_empty() || !i.rare_sats.is_empty())
    });
    let creates_assets = !analysis.new_inscriptions.is_empty()
        || analysis
            .rune_actions
            .as_ref()
            .is_some_and(|a| a.etching.is_some() || a.mint.is_some() || a.mint_amount_unknown);
    let rare_sats_move = analysis.inputs.iter().any(|i| !i.rare_sats.is_empty())
        || analysis.outputs.iter().any(|o| !o.rare_sats.is_empty());
    let owns = |i: usize| owns_output(&psbt.unsigned_tx.output[i].script_pubkey);
    let rune_outputs = incoming_rune_outputs(analysis, owns);
    let permitted_findings = analysis.findings.iter().all(|f| match f.code {
        FindingCode::AnyoneCanPay | FindingCode::SighashSingle => {
            f.input_index.is_some_and(|i| !analysis.inputs[i].is_mine)
        }
        FindingCode::PostageChanged | FindingCode::LargePostage => true,
        _ => false,
    });
    let foreign_mode_known = |i: usize| {
        matches!(modes[i], Some(1 | 131))
            || (modes[i] == Some(0) && psbt.spend_utxo(i).is_ok_and(|p| p.script_pubkey.is_p2tr()))
    };
    let modes_known = analysis.inputs.iter().enumerate().all(|(i, input)| {
        if input.is_mine {
            matches!(modes[i], None | Some(1))
                || (modes[i] == Some(0)
                    && psbt.spend_utxo(i).is_ok_and(|p| p.script_pubkey.is_p2tr()))
        } else {
            foreign_mode_known(i)
        }
    });
    let no_other_assets = !wallet_assets_move && !creates_assets && !rare_sats_move;
    let allocations = rune_outputs
        .as_ref()
        .and_then(|runes| incoming_allocations(analysis, owns, runes));
    if selected_all && selected_owned && no_other_assets && permitted_findings && modes_known {
        if let Some(allocations) = allocations.clone() {
            facts.level = WarningLevel::Safe;
            facts.informational_only = true;
            facts.incoming_postage_allocations = Some(allocations);
            return facts;
        }
    }
    if !constrained_sale && !selected_all {
        reasons.push(reason(R::PartialCommitment));
    }
    if !constrained_sale && !selected_owned {
        reasons.push(reason(R::SignsUnownedInput));
    }
    if wallet_assets_move {
        reasons.push(reason(R::WalletAssetsMove));
    }
    if creates_assets {
        reasons.push(reason(R::AssetCreation));
    }
    let incoming = analysis
        .inputs
        .iter()
        .any(|i| !i.is_mine && (!i.inscriptions.is_empty() || !i.runes.is_empty()))
        || analysis.rune_actions.is_some()
        || rare_sats_move;
    if !wallet_assets_move
        && !creates_assets
        && incoming
        && (rare_sats_move || allocations.is_none())
    {
        reasons.push(reason(R::IncomingAssetsUnverified));
    }
    if !permitted_findings {
        reasons.push(reason(R::CautionFindings));
    }
    let selected: HashSet<_> = operations.iter().map(|o| o.input_index).collect();
    // A wallet Taproot ALL/DEFAULT signature commits to every input, every
    // prevout amount and script, and every output (BIP341). In a constrained
    // sale (exact transaction, or scripts that also demand that ALL signature)
    // the wallet's signatures cannot be reused elsewhere, so nothing another
    // signer does later can change what the wallet approved: it can only
    // decline to sign. Deliberately limited to constrained sales, whose payout
    // and contribution are separately verified; generic PSBTs keep the binding
    // requirement until that wider rule is reviewed.
    let wallet_commits_all = constrained_sale
        && operations.iter().any(|o| {
            [0, 1].contains(&o.sighash)
                && psbt
                    .spend_utxo(o.input_index)
                    .is_ok_and(|p| p.script_pubkey.is_p2tr())
        });
    let mut unselected_bound = true;
    for (i, input) in analysis.inputs.iter().enumerate() {
        let bound = selected.contains(&i)
            || modes[i] == Some(1)
            || (modes[i] == Some(0)
                && psbt
                    .spend_utxo(i)
                    .is_ok_and(|prevout| prevout.script_pubkey.is_p2tr()))
            || (input.is_mine && modes[i].is_none())
            || wallet_commits_all;
        // Findings already rule this path out; naming the input then would
        // point at a signer that is not the cause.
        if !bound {
            unselected_bound = false;
            if analysis.findings.is_empty() {
                reasons.push(ReviewReasonV1::new(R::UnboundInput, Some(i)));
            }
        }
    }
    if !modes_known {
        for (i, input) in analysis.inputs.iter().enumerate() {
            if !input.is_mine && !foreign_mode_known(i) && modes[i].is_some() {
                reasons.push(ReviewReasonV1::new(R::ForeignSignatureUnverified, Some(i)));
            }
        }
    }
    if analysis.warning_level == WarningLevel::Safe
        && analysis.findings.is_empty()
        && (constrained_sale || (selected_all && selected_owned))
        && unselected_bound
    {
        facts.level = WarningLevel::Safe;
        return facts;
    }
    if !analysis.findings.is_empty() {
        reasons.push(reason(R::CautionFindings));
    }
    finish(facts, reasons)
}

/// Attach the reasons to a Warn review. Every Warn names at least one reason.
fn finish(mut facts: ReviewFactsV1, mut reasons: Vec<ReviewReasonV1>) -> ReviewFactsV1 {
    reasons.sort();
    reasons.dedup();
    if reasons.is_empty() {
        reasons.push(ReviewReasonV1::new(
            if facts.findings.is_empty() {
                ReviewReasonCodeV1::StructureInconsistent
            } else {
                ReviewReasonCodeV1::CautionFindings
            },
            None,
        ));
    }
    reasons.truncate(64);
    facts.reasons = reasons;
    facts
}

/// Owned outputs receiving incoming runes, or `None` when rune movement is not
/// routine. `Some(empty)` means the transaction involves no runes at all.
///
/// Routine means: an explicit, valid runestone (no cenotaph, burn, etching,
/// mint or protocol default transfer); the wallet's own inputs carry no runes;
/// and the simulated edict/pointer allocation conserves every rune id and
/// places every unit in a wallet output.
fn incoming_rune_outputs(
    analysis: &AnalysisResult,
    owns: impl Fn(usize) -> bool,
) -> Option<std::collections::BTreeSet<usize>> {
    let mut outputs = std::collections::BTreeSet::new();
    let any_runes = analysis.inputs.iter().any(|i| !i.runes.is_empty())
        || analysis.outputs.iter().any(|o| !o.runes.is_empty());
    let Some(actions) = analysis.rune_actions.as_ref() else {
        return (!any_runes).then_some(outputs);
    };
    if !actions.has_runestone
        || actions.is_cenotaph
        || !actions.burned.is_empty()
        || actions.etching.is_some()
        || actions.mint.is_some()
        || actions.mint_amount_unknown
        || actions.default_transfer_without_runestone
        || !any_runes
        || analysis
            .inputs
            .iter()
            .any(|i| i.is_mine && !i.runes.is_empty())
    {
        return None;
    }
    let mut balance = BTreeMap::<&str, (u128, u128)>::new();
    for amount in analysis.inputs.iter().flat_map(|i| &i.runes) {
        let entry = balance.entry(&amount.rune_id).or_default();
        entry.0 = entry.0.checked_add(amount.amount.parse().ok()?)?;
    }
    for output in &analysis.outputs {
        if output.runes.is_empty() {
            continue;
        }
        let vout = output.vout as usize;
        if output.is_op_return || !owns(vout) {
            return None;
        }
        for amount in &output.runes {
            let units: u128 = amount.amount.parse().ok()?;
            let entry = balance.get_mut(amount.rune_id.as_str())?;
            entry.1 = entry.1.checked_add(units)?;
        }
        outputs.insert(vout);
    }
    balance
        .values()
        .all(|(incoming, received)| *incoming > 0 && incoming == received)
        .then_some(outputs)
}

fn incoming_allocations(
    analysis: &AnalysisResult,
    owns: impl Fn(usize) -> bool,
    rune_outputs: &std::collections::BTreeSet<usize>,
) -> Option<BTreeMap<u32, IncomingPostageAllocationV1>> {
    let mut position = 0u64;
    let mut inputs = Vec::new();
    for input in &analysis.inputs {
        let start = position;
        position = position.checked_add(input.value)?;
        inputs.push((start, position, input));
    }
    position = 0;
    let mut outputs = Vec::new();
    for output in &analysis.outputs {
        let start = position;
        position = position.checked_add(output.value)?;
        outputs.push((start, position, output));
    }
    let protected: Vec<_> = inputs
        .iter()
        .filter(|(_, _, i)| !i.is_mine && !i.inscriptions.is_empty())
        .collect();
    if protected.is_empty() && rune_outputs.is_empty() {
        return None;
    }
    let mut acquired = HashSet::new();
    for (_, _, input) in &protected {
        for id in &input.inscriptions {
            let destination = analysis.inscription_destinations.get(id)?;
            let vout = destination.vout? as usize;
            let output = analysis.outputs.get(vout)?;
            if !owns(vout)
                || destination.offset >= output.value
                || !output.inscriptions.contains(id)
            {
                return None;
            }
            acquired.insert(vout);
        }
    }
    for (start, end, _) in &protected {
        let covered = outputs
            .iter()
            .filter(|(_, _, o)| acquired.contains(&(o.vout as usize)))
            .try_fold(0u64, |sum, (os, oe, _)| {
                sum.checked_add(end.min(oe).saturating_sub(*start.max(os)))
            })?;
        if covered != end - start {
            return None;
        }
    }
    let mut result = BTreeMap::new();
    for (start, end, output) in outputs
        .iter()
        .filter(|(_, _, o)| acquired.contains(&(o.vout as usize)))
    {
        let overlaps: Vec<_> = protected
            .iter()
            .filter(|(s, e, _)| s < end && e > start)
            .collect();
        if overlaps.iter().map(|(_, e, _)| *e).max()? != *end {
            return None;
        }
        let mut wallet = 0u64;
        for (s, e, input) in &inputs {
            let overlap = end.min(e).saturating_sub(*start.max(s));
            if overlap == 0 || (!input.is_mine && !input.inscriptions.is_empty()) {
                continue;
            }
            if !input.is_mine || !input.inscriptions.is_empty() {
                return None;
            }
            wallet = wallet.checked_add(overlap)?;
        }
        result.insert(
            output.vout,
            IncomingPostageAllocationV1 {
                output_value_sats: output.value,
                from_wallet_sats: wallet,
            },
        );
    }
    // Runes are not bound to sats, so a rune-only output's postage may come
    // from any input without inscriptions; only the wallet's share is stated.
    // Protected inscription ranges were proven to sit wholly inside acquired
    // inscription outputs above, so they cannot overlap these outputs.
    for (start, end, output) in outputs.iter().filter(|(_, _, o)| {
        rune_outputs.contains(&(o.vout as usize)) && !acquired.contains(&(o.vout as usize))
    }) {
        let mut wallet = 0u64;
        for (s, e, input) in &inputs {
            let overlap = end.min(e).saturating_sub(*start.max(s));
            if overlap > 0 && input.is_mine {
                wallet = wallet.checked_add(overlap)?;
            }
        }
        result.insert(
            output.vout,
            IncomingPostageAllocationV1 {
                output_value_sats: output.value,
                from_wallet_sats: wallet,
            },
        );
    }
    Some(result)
}

/// Specific established review blockers. Unknown future codes fail parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewBlockedCodeV1 {
    ParentUnavailable,
    ParentIdentityMismatch,
    ParentUnconfirmed,
    NamedInscriptionUnconfirmed,
    IndexerStale,
    OutpointSpent,
    PrevoutMismatch,
    ParentResourceLimit,
    BackendUnavailable,
    AssetIdentityUnverified,
    IndexerUnavailable,
    ChainMismatch,
    ReviewStale,
    UnsupportedRequest,
    StatusUnavailable,
    EvidenceInconsistent,
    FeePolicyExceeded,
    InscriptionBurn,
    PaymentAddressMismatch,
    /// An inscription commit in the batch spends a wallet coin that holds an
    /// inscription, runes or rare sats, which the commit would move to the
    /// reveal and the reveal onto the new inscription.
    CommitSpendsProtectedAsset,
}
impl ReviewBlockedCodeV1 {
    pub fn upstream_code(self) -> &'static str {
        match self {
            Self::ParentUnavailable => "REVIEW_PARENT_UNAVAILABLE",
            Self::ParentIdentityMismatch => "REVIEW_PARENT_IDENTITY_MISMATCH",
            Self::ParentUnconfirmed => "REVIEW_PARENT_UNCONFIRMED",
            Self::NamedInscriptionUnconfirmed => "REVIEW_NAMED_INSCRIPTION_UNCONFIRMED",
            Self::IndexerStale => "REVIEW_INDEXER_STALE",
            Self::OutpointSpent => "REVIEW_OUTPOINT_SPENT",
            Self::PrevoutMismatch => "REVIEW_PREVOUT_MISMATCH",
            Self::ParentResourceLimit => "REVIEW_PARENT_RESOURCE_LIMIT",
            Self::BackendUnavailable => "REVIEW_BACKEND_UNAVAILABLE",
            Self::AssetIdentityUnverified => "REVIEW_ASSET_IDENTITY_UNVERIFIED",
            Self::IndexerUnavailable => "REVIEW_INDEXER_UNAVAILABLE",
            Self::ChainMismatch => "REVIEW_CHAIN_MISMATCH",
            Self::ReviewStale => "REVIEW_STALE",
            Self::UnsupportedRequest => "REVIEW_UNSUPPORTED_REQUEST",
            Self::StatusUnavailable => "REVIEW_STATUS_UNAVAILABLE",
            Self::EvidenceInconsistent => "REVIEW_EVIDENCE_INCONSISTENT",
            Self::FeePolicyExceeded => "REVIEW_FEE_POLICY_EXCEEDED",
            Self::InscriptionBurn => "REVIEW_INSCRIPTION_BURN",
            Self::PaymentAddressMismatch => "REVIEW_PAYMENT_ADDRESS_MISMATCH",
            Self::CommitSpendsProtectedAsset => "REVIEW_COMMIT_SPENDS_PROTECTED_ASSET",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewInputOwnershipV1 {
    Unknown,
    Foreign,
    Wallet,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewBlockedV1 {
    pub version: u8,
    pub code: ReviewBlockedCodeV1,
    pub ownership: ReviewInputOwnershipV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_index: Option<usize>,
}
/// Strict bounded parser for the existing string transport. No private payloads
/// are accepted; callers must retain a generic refusal for malformed markers.
pub fn parse_review_blocked_error(error: &str) -> Option<ReviewBlockedV1> {
    if error.len() > 512 {
        return None;
    }
    let payload = error.strip_prefix("REVIEW_BLOCKED_V1:")?;
    let raw: serde_json::Value = serde_json::from_str(payload).ok()?;
    if raw
        .get("inputIndex")
        .is_some_and(serde_json::Value::is_null)
    {
        return None;
    }
    let value: ReviewBlockedV1 = serde_json::from_str(payload).ok()?;
    if value.version != 1 || value.input_index.is_some_and(|i| i > 255) {
        return None;
    }
    Some(value)
}

/// Local navigation only: no signing plan, account address, or financial facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAccountMismatchV1 {
    pub version: u8,
    pub account_index: u32,
    pub input_index: usize,
}
pub fn parse_review_account_mismatch_error(error: &str) -> Option<ReviewAccountMismatchV1> {
    if error.len() > 256 {
        return None;
    }
    let payload = error.strip_prefix("REVIEW_ACCOUNT_MISMATCH_V1:")?;
    let value: ReviewAccountMismatchV1 = serde_json::from_str(payload).ok()?;
    (value.version == 1
        && value.account_index < crate::MAX_DISCOVERY_ACCOUNTS
        && value.input_index < 256)
        .then_some(value)
}
pub fn validate_review_account_indices(indices: &[u32]) -> Result<(), String> {
    if indices.len() > crate::MAX_DISCOVERY_ACCOUNTS as usize
        || indices
            .iter()
            .any(|index| *index >= crate::MAX_DISCOVERY_ACCOUNTS)
        || indices.iter().collect::<HashSet<_>>().len() != indices.len()
    {
        return Err("generic.invalid_review_accounts".into());
    }
    Ok(())
}
pub(crate) fn review_account_mismatch(account_index: u32, input_index: usize) -> String {
    let value = ReviewAccountMismatchV1 {
        version: 1,
        account_index,
        input_index,
    };
    format!(
        "REVIEW_ACCOUNT_MISMATCH_V1:{}",
        serde_json::to_string(&value).expect("bounded scalar diagnostic")
    )
}
/// Bounded diagnostic transport through the existing string error boundary.
/// No source URLs, outpoints, script bytes or request bodies are included.
pub(crate) fn blocked(code: &'static str, input_index: Option<usize>, foreign: bool) -> String {
    let mut value = serde_json::json!({"version":1,"code":code,"ownership":if foreign {"foreign"} else {"unknown"}});
    if let Some(index) = input_index {
        value["inputIndex"] = serde_json::json!(index);
    }
    format!("REVIEW_BLOCKED_V1:{value}")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn account_mismatch_contract_is_closed_bounded_and_not_a_review_blocker() {
        let marker = review_account_mismatch(0, 255);
        assert_eq!(
            parse_review_account_mismatch_error(&marker),
            Some(ReviewAccountMismatchV1 {
                version: 1,
                account_index: 0,
                input_index: 255
            })
        );
        assert!(parse_review_blocked_error(&marker).is_none());
        for invalid in [
            marker.replace("\"version\":1", "\"version\":2"),
            marker.replace("\"version\":1", "\"version\":1.0"),
            marker.replace("\"accountIndex\":0", "\"accountIndex\":0e0"),
            marker.replace("\"accountIndex\":0", "\"accountIndex\":-0"),
            marker.replace("\"accountIndex\":0", "\"accountIndex\":100"),
            marker.replace("\"inputIndex\":255", "\"inputIndex\":256"),
            marker.replace('{', "{\"accountIndex\":1,"),
            marker.replace('{', "{\"allowed\":true,"),
            format!("{marker}extra"),
            format!("REVIEW_ACCOUNT_MISMATCH_V1:{}", " ".repeat(256)),
        ] {
            assert!(parse_review_account_mismatch_error(&invalid).is_none());
        }
        assert!(validate_review_account_indices(&[0, 99]).is_ok());
        for indices in [
            vec![0, 0],
            vec![crate::MAX_DISCOVERY_ACCOUNTS],
            vec![0; 101],
        ] {
            assert!(validate_review_account_indices(&indices).is_err());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn shared_public_review_vectors_recompute_identical_native_and_wasm_facts() {
        use base64::Engine;
        let rows: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../test-vectors/typed-review-v1.json")).unwrap();
        assert_eq!(rows.len(), 4);
        for row in rows {
            let request: crate::psbt_batch::PsbtBatchRequestV1 =
                serde_json::from_value(row["request"].clone()).unwrap();
            let plan: crate::psbt_batch::PsbtBatchSigningPlanV1 =
                serde_json::from_value(row["plan"].clone()).unwrap();
            plan.validate().unwrap();
            let analysis: AnalysisResult =
                serde_json::from_value(row["analyses"][0].clone()).unwrap();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&request.entries[0].psbt)
                .unwrap();
            let psbt = Psbt::deserialize(&bytes).unwrap();
            let owned: HashSet<usize> = if request.entries[0].purchase.is_some() {
                row["analyses"][0]["action_semantics"]["inscriptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a["destinationVout"].as_u64().unwrap() as usize)
                    .collect()
            } else {
                row["analyses"][0]["foreign_facts"]["ownedOutputIndices"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i.as_u64().unwrap() as usize)
                    .collect()
            };
            let expected = &plan.entries[0].review_facts;
            assert_eq!(
                &derive_review_facts(
                    &psbt,
                    &analysis,
                    &plan.entries[0].operations,
                    |script| psbt
                        .unsigned_tx
                        .output
                        .iter()
                        .enumerate()
                        .any(|(i, o)| owned.contains(&i) && o.script_pubkey == *script),
                    false
                ),
                expected
            );
            assert_eq!(expected.findings, analysis.findings);
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn facts_schema_rejects_unknown_versions_indices_and_danger_downgrades() {
        let original = ReviewFactsV1 {
            version: 1,
            level: WarningLevel::Warn,
            informational_only: false,
            findings: vec![],
            incoming_postage_allocations: None,
            unconfirmed_delivery: None,
            wallet_bound: None,
            input_confirmations: Vec::new(),
            reasons: vec![ReviewReasonV1::new(
                ReviewReasonCodeV1::CautionFindings,
                None,
            )],
        };
        original.validate(2).unwrap();
        let mut bad = original.clone();
        bad.version = 2;
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.findings.push(ReviewFindingV1::new(
            FindingCode::SighashSingle,
            WarningLevel::Warn,
            Some(2),
        ));
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.findings.push(ReviewFindingV1::new(
            FindingCode::SighashNone,
            WarningLevel::Danger,
            Some(0),
        ));
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.level = WarningLevel::Safe;
        bad.findings.push(ReviewFindingV1::new(
            FindingCode::SighashSingle,
            WarningLevel::Warn,
            Some(0),
        ));
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.informational_only = true;
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.incoming_postage_allocations = Some(BTreeMap::new());
        assert!(bad.validate(2).is_err());
        // No level but Warn carries a reason; a Warn without reasons (older
        // Core) still validates.
        let mut older = original.clone();
        older.reasons.clear();
        older.validate(2).unwrap();
        let mut bad = original.clone();
        bad.level = WarningLevel::Safe;
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.reasons = vec![ReviewReasonV1::new(
            ReviewReasonCodeV1::UnboundInput,
            Some(2),
        )];
        assert!(bad.validate(2).is_err());
        let mut bad = original.clone();
        bad.reasons = vec![ReviewReasonV1::new(ReviewReasonCodeV1::CautionFindings, None); 65];
        assert!(bad.validate(2).is_err());
        let mut safe = original.clone();
        safe.level = WarningLevel::Safe;
        safe.reasons.clear();
        safe.validate(2).unwrap();
        assert!(serde_json::to_value(&safe)
            .unwrap()
            .get("reasons")
            .is_none());
        assert!(serde_json::from_str::<ReviewReasonV1>(r#"{"code":"future_reason"}"#).is_err());
        let mut value = serde_json::to_value(&original).unwrap();
        value["hostSafeOverride"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ReviewFactsV1>(value).is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn shield_produces_typed_commitment_and_asset_findings() {
        use base64::Engine;
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../test-vectors/external-operation-plan-v1.json"
        ))
        .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(vector["preparedPsbtBase64"].as_str().unwrap())
            .unwrap();
        let original = Psbt::deserialize(&bytes).unwrap();
        for mode in [0u32, 1, 2, 3, 129, 131] {
            let mut psbt = original.clone();
            psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(mode));
            let mut analysis = crate::ordinals::shield::analyze_psbt(
                &psbt,
                &Default::default(),
                bitcoin::Network::Bitcoin,
            )
            .unwrap();
            crate::ordinals::shield::apply_asset_verification(&mut analysis, false);
            let has = |code| analysis.findings.iter().any(|f| f.code == code);
            assert_eq!(has(FindingCode::AnyoneCanPay), mode & 128 != 0);
            assert_eq!(has(FindingCode::SighashSingle), mode & 31 == 3);
            assert_eq!(has(FindingCode::SighashNone), mode & 31 == 2);
            assert!(has(FindingCode::AssetsUnverified));
            if mode & 31 == 2 {
                assert!(analysis
                    .findings
                    .iter()
                    .any(|f| f.code == FindingCode::SighashNone
                        && f.severity == WarningLevel::Danger));
            }
        }
        for op_return in [false, true] {
            let mut psbt = original.clone();
            psbt.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(1);
            if op_return {
                psbt.unsigned_tx.output[0].script_pubkey = bitcoin::script::Builder::new()
                    .push_opcode(bitcoin::opcodes::all::OP_RETURN)
                    .into_script();
            }
            let analysis = crate::ordinals::shield::analyze_psbt(
                &psbt,
                &Default::default(),
                bitcoin::Network::Bitcoin,
            )
            .unwrap();
            assert_eq!(
                analysis
                    .findings
                    .iter()
                    .any(|f| f.code == FindingCode::DustOutput),
                !op_return
            );
            assert!(analysis
                .findings
                .iter()
                .any(|f| f.code == FindingCode::ExcessiveFee));
        }
        for (output_sats, excessive) in [(24_800, false), (24_750, true)] {
            let mut psbt = original.clone();
            psbt.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(output_sats);
            let analysis = crate::ordinals::shield::analyze_psbt(
                &psbt,
                &Default::default(),
                bitcoin::Network::Bitcoin,
            )
            .unwrap();
            assert_eq!(
                analysis
                    .findings
                    .iter()
                    .any(|f| f.code == FindingCode::ExcessiveFee),
                excessive
            );
        }
        let point = original.unsigned_tx.input[0].previous_output;
        let rune_holdings = [(
            (point.txid, point.vout),
            vec![("100:1".to_string(), 25u128)],
        )]
        .into_iter()
        .collect();
        let no_inscriptions = Default::default();
        let no_rare = Default::default();
        let no_mints = Default::default();
        let mut no_destination = original.clone();
        no_destination.unsigned_tx.output[0].script_pubkey = bitcoin::script::Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .into_script();
        let burned = crate::ordinals::shield::analyze_psbt_with_context(
            &no_destination,
            &crate::ordinals::shield::ShieldContext {
                known_inscriptions: &no_inscriptions,
                known_runes: &rune_holdings,
                known_rare_sats: &no_rare,
                input_scope: None,
                network: bitcoin::Network::Bitcoin,
                mint_terms: &no_mints,
                assets_verified: true,
            },
        )
        .unwrap();
        assert!(
            burned
                .rune_actions
                .as_ref()
                .unwrap()
                .default_transfer_without_runestone
        );
        assert_ne!(burned.rune_actions.as_ref().unwrap().burned.len(), 0);
        assert!(burned
            .findings
            .iter()
            .any(|f| f.code == FindingCode::RuneDefaultTransfer));
        assert!(burned
            .findings
            .iter()
            .any(|f| f.code == FindingCode::RuneFlow && f.severity == WarningLevel::Danger));
        assert_eq!(burned.warning_level, WarningLevel::Danger);

        let known = [(
            (point.txid, point.vout),
            vec![(format!("{}i0", "ab".repeat(32)), 0)],
        )]
        .into_iter()
        .collect();
        let mut psbt = original.clone();
        psbt.unsigned_tx.output[0].script_pubkey = bitcoin::ScriptBuf::new();
        let analysis =
            crate::ordinals::shield::analyze_psbt(&psbt, &known, bitcoin::Network::Bitcoin)
                .unwrap();
        assert!(analysis
            .findings
            .iter()
            .any(|f| f.code == FindingCode::NonTaprootDestination));
        let mut psbt = original.clone();
        psbt.unsigned_tx.output[0].value = psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
        let analysis = crate::ordinals::shield::analyze_psbt(
            &psbt,
            &Default::default(),
            bitcoin::Network::Bitcoin,
        )
        .unwrap();
        assert!(analysis
            .findings
            .iter()
            .any(|f| f.code == FindingCode::ZeroFee));
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn large_postage_flags_merges_not_a_whole_coin_moving() {
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
        let taproot = ScriptBuf::from_bytes([vec![0x51, 0x20], vec![7; 32]].concat());
        let coin = |tag: u8, sats: u64| {
            (
                TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
                    ..Default::default()
                },
                TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey: taproot.clone(),
                },
            )
        };
        let id = format!("{}i0", "ab".repeat(32));
        // (inscription coin sats, offset in coin, other coin sats, outputs)
        let cases: [(u64, u64, u64, Vec<u64>, bool); 6] = [
            (20_000, 0, 20_000, vec![20_000, 19_000], false), // whole coin moves
            (20_000, 7, 20_000, vec![20_000, 19_000], false), // same coin, inner offset
            (20_000, 0, 20_000, vec![30_000, 9_000], true),   // merged with other sats
            (10_000, 0, 20_000, vec![10_000, 19_000], false), // small postage
            (10_000, 0, 20_000, vec![12_000, 17_000], true),  // grew past 10k
            (20_000, 0, 20_000, vec![5_000, 15_000, 19_000], false), // split smaller
        ];
        for (sats, offset, other, outputs, large) in cases {
            let parts = [coin(1, sats), coin(2, other)];
            let mut psbt = Psbt::from_unsigned_tx(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: parts.iter().map(|(i, _)| i.clone()).collect(),
                output: outputs
                    .iter()
                    .map(|v| TxOut {
                        value: Amount::from_sat(*v),
                        script_pubkey: taproot.clone(),
                    })
                    .collect(),
            })
            .unwrap();
            for (input, (_, prevout)) in psbt.inputs.iter_mut().zip(&parts) {
                input.witness_utxo = Some(prevout.clone());
            }
            let known = [(
                (parts[0].0.previous_output.txid, 0),
                vec![(id.clone(), offset)],
            )]
            .into_iter()
            .collect();
            let analysis =
                crate::ordinals::shield::analyze_psbt(&psbt, &known, bitcoin::Network::Bitcoin)
                    .unwrap();
            assert_eq!(
                analysis
                    .findings
                    .iter()
                    .any(|f| f.code == FindingCode::LargePostage),
                large,
                "{sats} @ {offset} -> {outputs:?}"
            );
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn blocked_transport_is_strict_bounded_and_private() {
        let error = blocked("parent_unconfirmed", Some(3), false);
        let parsed = parse_review_blocked_error(&error).unwrap();
        assert_eq!(parsed.code, ReviewBlockedCodeV1::ParentUnconfirmed);
        assert_eq!(parsed.input_index, Some(3));
        assert_eq!(parsed.ownership, ReviewInputOwnershipV1::Unknown);
        for changed in [
            error.replace("\"version\":1", "\"version\":2"),
            error.replace("parent_unconfirmed", "future_code"),
            error.replace("unknown", "seller"),
            error.replace(":3,", ":256,"),
            error.replace('{', "{\"rawPsbt\":\"private\","),
            format!("{error}extra"),
            format!("REVIEW_BLOCKED_V1:{}", " ".repeat(600)),
        ] {
            assert!(
                parse_review_blocked_error(&changed).is_none(),
                "malformed accepted"
            );
        }
        assert!(
            serde_json::from_str::<ReviewFindingV1>(r#"{"code":"future","severity":"Safe"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<ReviewFindingV1>(
            r#"{"code":"sighash_single","severity":"Unknown"}"#
        )
        .is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn policy_blockers_have_closed_private_native_and_wasm_contracts() {
        for (code, expected, upstream) in [
            (
                "fee_policy_exceeded",
                ReviewBlockedCodeV1::FeePolicyExceeded,
                "REVIEW_FEE_POLICY_EXCEEDED",
            ),
            (
                "inscription_burn",
                ReviewBlockedCodeV1::InscriptionBurn,
                "REVIEW_INSCRIPTION_BURN",
            ),
        ] {
            let marker = blocked(code, None, false);
            let reason = parse_review_blocked_error(&marker).unwrap();
            assert_eq!(reason.code, expected);
            assert_eq!(reason.code.upstream_code(), upstream);
            assert_eq!(reason.input_index, None);
            assert_eq!(reason.ownership, ReviewInputOwnershipV1::Unknown);
            assert_eq!(
                serde_json::to_value(&reason).unwrap(),
                serde_json::json!({"version":1,"code":code,"ownership":"unknown"})
            );
            for invalid in [
                marker.replace(code, "future_policy"),
                marker.replace("\"version\":1", "\"version\":2"),
                marker.replace('{', "{\"feeSats\":1,"),
                marker.replace('{', "{\"code\":\"unsupported_request\","),
            ] {
                assert!(parse_review_blocked_error(&invalid).is_none());
            }
        }
    }
}
