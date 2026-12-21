//! Typed transfer and constructed-transaction intents and PSBT validation.

use super::fees::fee_rate_from_sat_per_vb_f64;
use crate::error::ZincError;
use crate::wallet::ZincWallet;
use bitcoin::address::NetworkUnchecked;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Amount, FeeRate};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Typed request for PSBT creation in native Rust flows.
#[derive(Debug, Clone)]
pub struct CreatePsbtRequest {
    /// Recipient address (network checked at build time).
    pub recipient: Address<NetworkUnchecked>,
    /// Amount in satoshis.
    pub amount: Amount,
    /// Fee rate in sat/vB.
    pub fee_rate: FeeRate,
}

impl CreatePsbtRequest {
    /// Build a typed request from transport-friendly inputs.
    pub fn from_parts(
        recipient: &str,
        amount_sats: u64,
        fee_rate_sat_vb: f64,
    ) -> Result<Self, ZincError> {
        let recipient = recipient
            .parse::<Address<NetworkUnchecked>>()
            .map_err(|e| ZincError::ConfigError(format!("Invalid address: {e}")))?;
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;

        Ok(Self {
            recipient,
            amount: Amount::from_sat(amount_sats),
            fee_rate,
        })
    }
}

/// Transport-friendly PSBT creation request used by WASM/RPC boundaries.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePsbtTransportRequest {
    /// Recipient address string.
    pub recipient: String,
    /// Amount in satoshis.
    pub amount_sats: u64,
    /// Fee rate in sat/vB. Fractional (sub-sat) rates are supported.
    pub fee_rate_sat_vb: f64,
}

/// Exact ordinary-Bitcoin transfer contract carried from construction to signing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitcoinTransferIntent {
    /// Network-checked recipient address.
    pub recipient: String,
    /// Exact recipient value in satoshis.
    pub amount_sats: u64,
    /// Output index selected for the recipient during construction.
    pub recipient_vout: u32,
    /// Exact ordered input set selected during construction.
    pub input_outpoints: Vec<String>,
    /// Exact mining fee authorized by the constructed transaction.
    pub fee_sats: u64,
}

/// Audited ordinary-Bitcoin transfer construction result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitcoinTransferResult {
    /// Unsigned PSBT encoded as base64.
    pub psbt: String,
    /// Intent that must be supplied again at the signing boundary.
    pub intent: BitcoinTransferIntent,
}

/// Exact Bitcoin transaction facts retained by every first-party constructed
/// intent. The txid binds version, locktime, sequences, inputs, and outputs;
/// the expanded fields support precise mismatch errors and review rendering.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactTransactionTemplate {
    pub unsigned_txid: String,
    pub input_outpoints: Vec<String>,
    pub outputs: Vec<ExactTransactionOutput>,
    pub fee_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactTransactionOutput {
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CoinControlAction {
    Consolidate,
    Salvage,
    Split,
    ExtractRareSats,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InscriptionTransferIntentDetails {
    pub transaction: ExactTransactionTemplate,
    pub inscription_ids: Vec<String>,
    pub recipient: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CpfpIntentDetails {
    pub transaction: ExactTransactionTemplate,
    pub requested_txid: String,
    pub parent_txid: String,
    pub anchor_outpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelIntentDetails {
    pub transaction: ExactTransactionTemplate,
    pub original_txid: String,
    pub conflict_outpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoinControlIntentDetails {
    pub transaction: ExactTransactionTemplate,
    pub action: CoinControlAction,
    pub selected_outpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartSendWithSalvageIntentDetails {
    pub transaction: ExactTransactionTemplate,
    pub recipient: String,
    pub amount_sats: u64,
    pub selected_outpoints: Vec<String>,
}

/// Operation-specific authorization carried from a first-party builder to the
/// final software or hardware signing boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "camelCase")]
pub enum ConstructedTransactionIntent {
    InscriptionTransfer(InscriptionTransferIntentDetails),
    Cpfp(CpfpIntentDetails),
    Cancel(CancelIntentDetails),
    CoinControl(CoinControlIntentDetails),
    SmartSendWithSalvage(SmartSendWithSalvageIntentDetails),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InscriptionTransferIntentRequest {
    pub inscription_ids: Vec<String>,
    pub recipient: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CpfpIntentRequest {
    pub requested_txid: String,
    pub parent_txid: String,
    pub anchor_outpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelIntentRequest {
    pub original_txid: String,
    pub conflict_outpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoinControlIntentRequest {
    pub action: CoinControlAction,
    pub selected_outpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartSendWithSalvageIntentRequest {
    pub recipient: String,
    pub amount_sats: u64,
    pub selected_outpoints: Vec<String>,
}

/// Transport request used to mint an intent only after the operation-specific
/// facts have been checked against the constructed PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "camelCase")]
pub enum ConstructedTransactionIntentRequest {
    InscriptionTransfer(InscriptionTransferIntentRequest),
    Cpfp(CpfpIntentRequest),
    Cancel(CancelIntentRequest),
    CoinControl(CoinControlIntentRequest),
    SmartSendWithSalvage(SmartSendWithSalvageIntentRequest),
}

impl TryFrom<CreatePsbtTransportRequest> for CreatePsbtRequest {
    type Error = ZincError;

    fn try_from(value: CreatePsbtTransportRequest) -> Result<Self, Self::Error> {
        Self::from_parts(&value.recipient, value.amount_sats, value.fee_rate_sat_vb)
    }
}

/// Exact Rune transfer contract carried across UI/WASM/signing boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneTransferIntent {
    /// Canonical Rune ID in `block:tx` form.
    pub rune_id: String,
    /// Raw base-unit amount as a decimal string.
    pub amount: String,
    /// Network-checked recipient address.
    pub recipient: String,
    /// Output which must receive exactly `amount` of `rune_id`.
    pub recipient_vout: u32,
}

/// Transport-safe request for constructing a Rune transfer.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRuneTransferRequest {
    /// Canonical Rune ID in `block:tx` form.
    pub rune_id: String,
    /// Raw base-unit amount as a decimal string.
    pub amount: String,
    /// Recipient address.
    pub recipient: String,
    /// Fee rate in sat/vB. Fractional (sub-sat) rates are supported.
    pub fee_rate_sat_vb: f64,
    /// Optional postage override. Defaults to 546 sats and is raised to the
    /// scripts' minimum non-dust value when necessary.
    #[serde(default)]
    pub postage_sats: Option<u64>,
}

/// Audited Rune transfer construction result.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneTransferResult {
    /// Unsigned PSBT encoded as base64.
    pub psbt: String,
    /// Exact fee in satoshis.
    pub fee_sats: u64,
    /// Estimated signed virtual size.
    pub vsize: u64,
    /// Postage attached to recipient and Rune change outputs.
    pub postage_sats: u64,
    /// Deterministically selected Rune-bearing inputs.
    pub rune_input_outpoints: Vec<String>,
    /// Additional cardinal-only inputs selected to pay postage/fees.
    pub cardinal_input_outpoints: Vec<String>,
    /// Intent callers must pass back to `signPsbt`.
    pub intent: RuneTransferIntent,
    /// Wallet-owned Rune change output, when needed.
    pub rune_change_vout: Option<u32>,
    /// Intent-aware Shield analysis. Canonical exact sends use Rune default
    /// transfer; its generic foreign-output warning is removed only after the
    /// exact intent has passed engine validation.
    pub analysis: crate::ordinals::shield::AnalysisResult,
}

/// One Rune and amount in a batch transfer request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneBatchTransferItem {
    /// Canonical Rune ID in `block:tx` form.
    pub rune_id: String,
    /// Raw base-unit amount as a decimal string.
    pub amount: String,
}

/// Transport-safe request for sending several Runes to one recipient in one
/// transaction.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRuneBatchTransferRequest {
    /// The Runes to send, at least two, each at most once.
    pub transfers: Vec<RuneBatchTransferItem>,
    /// Recipient address. Every Rune goes to this address.
    pub recipient: String,
    /// Fee rate in sat/vB. Fractional (sub-sat) rates are supported.
    pub fee_rate_sat_vb: f64,
    /// Optional postage override. Defaults to 546 sats and is raised to the
    /// scripts' minimum non-dust value when necessary.
    #[serde(default)]
    pub postage_sats: Option<u64>,
}

/// One approved delivery in a batch transfer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneBatchTransferOutput {
    /// Canonical Rune ID in `block:tx` form.
    pub rune_id: String,
    /// Raw base-unit amount as a decimal string.
    pub amount: String,
    /// Output which must receive exactly `amount` of `rune_id` and no other Rune.
    pub recipient_vout: u32,
}

/// Exact batch Rune transfer contract carried across UI/WASM/signing boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneBatchTransferIntent {
    /// Network-checked recipient address of every approved output.
    pub recipient: String,
    /// One approved delivery per Rune.
    pub transfers: Vec<RuneBatchTransferOutput>,
}

/// Audited batch Rune transfer construction result.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneBatchTransferResult {
    /// Unsigned PSBT encoded as base64.
    pub psbt: String,
    /// Exact fee in satoshis.
    pub fee_sats: u64,
    /// Estimated signed virtual size.
    pub vsize: u64,
    /// Postage attached to each recipient output and to Rune change.
    pub postage_sats: u64,
    /// Deterministically selected Rune-bearing inputs.
    pub rune_input_outpoints: Vec<String>,
    /// Additional cardinal-only inputs selected to pay postage/fees.
    pub cardinal_input_outpoints: Vec<String>,
    /// Intent callers must pass back when signing.
    pub intent: RuneBatchTransferIntent,
    /// Wallet-owned Rune change output, when needed.
    pub rune_change_vout: Option<u32>,
    /// Shield analysis of the validated transaction.
    pub analysis: crate::ordinals::shield::AnalysisResult,
}

/// A Rune balance split by whether a transfer can move it now. Amounts are raw
/// base units as decimal strings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneSendableBalance {
    /// Canonical Rune ID in `block:tx` form.
    pub rune_id: String,
    /// Everything the wallet's verified state holds.
    pub total: String,
    /// What a transfer can spend now.
    pub sendable: String,
    /// Held on outputs that also carry an inscription; never spent by a Rune transfer.
    pub held_with_inscriptions: String,
    /// Held on outputs that carry a protected rare sat; never spent by a Rune transfer.
    pub held_with_rare_sats: String,
}

impl ZincWallet {
    /// Revalidate an engine-issued ordinary transfer intent against exact PSBT bytes.
    pub fn validate_bitcoin_transfer_psbt(
        &self,
        psbt: &Psbt,
        intent: &BitcoinTransferIntent,
    ) -> Result<(), String> {
        let recipient = Address::from_str(&intent.recipient)
            .map_err(|error| format!("Invalid Bitcoin transfer recipient: {error}"))?
            .require_network(self.vault_wallet.network())
            .map_err(|error| format!("Bitcoin transfer recipient network mismatch: {error}"))?;
        let recipient_index = usize::try_from(intent.recipient_vout)
            .map_err(|_| "Bitcoin recipient output index is invalid".to_string())?;
        let recipient_output = psbt
            .unsigned_tx
            .output
            .get(recipient_index)
            .ok_or_else(|| "Bitcoin recipient output is missing".to_string())?;
        if recipient_output.script_pubkey != recipient.script_pubkey()
            || recipient_output.value.to_sat() != intent.amount_sats
        {
            return Err(
                "Bitcoin recipient output does not match the approved address and amount"
                    .to_string(),
            );
        }

        let actual_inputs: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output.to_string())
            .collect();
        if actual_inputs != intent.input_outpoints {
            return Err("Bitcoin transfer input set differs from the approved intent".to_string());
        }

        let is_mine = |script: &bitcoin::ScriptBuf| {
            self.vault_wallet.is_mine(script.clone())
                || self
                    .payment_wallet
                    .as_ref()
                    .is_some_and(|wallet| wallet.is_mine(script.clone()))
        };
        for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
            if index != recipient_index && !is_mine(&output.script_pubkey) {
                return Err(format!(
                    "Bitcoin transfer contains an unapproved external output at index {index}"
                ));
            }
        }

        let fee_sats = Self::exact_psbt_fee_sats(psbt)?;
        if fee_sats != intent.fee_sats {
            return Err(format!(
                "Bitcoin transfer fee mismatch: approved {} sats, transaction pays {fee_sats} sats",
                intent.fee_sats
            ));
        }
        Ok(())
    }

    fn exact_transaction_template(psbt: &Psbt) -> Result<ExactTransactionTemplate, String> {
        Ok(ExactTransactionTemplate {
            unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
            input_outpoints: psbt
                .unsigned_tx
                .input
                .iter()
                .map(|input| input.previous_output.to_string())
                .collect(),
            outputs: psbt
                .unsigned_tx
                .output
                .iter()
                .map(|output| ExactTransactionOutput {
                    value_sats: output.value.to_sat(),
                    script_pubkey_hex: output.script_pubkey.to_hex_string(),
                })
                .collect(),
            fee_sats: Self::exact_psbt_fee_sats(psbt)?,
        })
    }

    fn validate_exact_transaction_template(
        psbt: &Psbt,
        expected: &ExactTransactionTemplate,
    ) -> Result<(), String> {
        let actual = Self::exact_transaction_template(psbt)?;
        if actual.unsigned_txid != expected.unsigned_txid {
            return Err(
                "Constructed transaction bytes differ from the approved intent".to_string(),
            );
        }
        if actual.input_outpoints != expected.input_outpoints {
            return Err(
                "Constructed transaction input ordering differs from the approved intent"
                    .to_string(),
            );
        }
        if actual.outputs != expected.outputs {
            return Err(
                "Constructed transaction outputs differ from the approved intent".to_string(),
            );
        }
        if actual.fee_sats != expected.fee_sats {
            return Err(format!(
                "Constructed transaction fee mismatch: approved {} sats, transaction pays {} sats",
                expected.fee_sats, actual.fee_sats
            ));
        }
        Ok(())
    }

    pub(crate) fn owns_output_script(&self, script: &bitcoin::ScriptBuf) -> bool {
        if let Some(index) = &self.watch_index {
            return index.index_of_spk(script.clone()).is_some();
        }
        self.vault_wallet.is_mine(script.clone())
            || self
                .payment_wallet
                .as_ref()
                .is_some_and(|wallet| wallet.is_mine(script.clone()))
    }

    fn require_wallet_owned_outputs(&self, psbt: &Psbt, operation: &str) -> Result<(), String> {
        for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
            if !self.owns_output_script(&output.script_pubkey) {
                return Err(format!(
                    "{operation} contains a non-wallet output at index {index}"
                ));
            }
        }
        Ok(())
    }

    fn input_outpoint_set(psbt: &Psbt) -> std::collections::HashSet<bitcoin::OutPoint> {
        psbt.unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect()
    }

    fn inscription_ids_in_inputs(
        &self,
        psbt: &Psbt,
    ) -> Result<std::collections::BTreeSet<String>, String> {
        let inputs = Self::input_outpoint_set(psbt);
        let ids: std::collections::BTreeSet<_> = self
            .signing_inscriptions()
            .filter(|inscription| inputs.contains(&inscription.satpoint.outpoint))
            .map(|inscription| inscription.id.clone())
            .collect();
        if inputs
            .iter()
            .any(|outpoint| self.signing_input_is_protected(outpoint))
            && ids.is_empty()
        {
            return Err(
                "Inscription metadata is incomplete for a protected transaction input".to_string(),
            );
        }
        Ok(ids)
    }

    /// Mint an operation-specific intent after checking the first-party request
    /// against the exact transaction returned by its builder.
    pub fn create_constructed_transaction_intent(
        &self,
        psbt: &Psbt,
        request: ConstructedTransactionIntentRequest,
    ) -> Result<ConstructedTransactionIntent, String> {
        let transaction = Self::exact_transaction_template(psbt)?;
        let intent = match request {
            ConstructedTransactionIntentRequest::InscriptionTransfer(details) => {
                ConstructedTransactionIntent::InscriptionTransfer(
                    InscriptionTransferIntentDetails {
                        transaction,
                        inscription_ids: details.inscription_ids,
                        recipient: details.recipient,
                    },
                )
            }
            ConstructedTransactionIntentRequest::Cpfp(details) => {
                ConstructedTransactionIntent::Cpfp(CpfpIntentDetails {
                    transaction,
                    requested_txid: details.requested_txid,
                    parent_txid: details.parent_txid,
                    anchor_outpoint: details.anchor_outpoint,
                })
            }
            ConstructedTransactionIntentRequest::Cancel(details) => {
                ConstructedTransactionIntent::Cancel(CancelIntentDetails {
                    transaction,
                    original_txid: details.original_txid,
                    conflict_outpoints: details.conflict_outpoints,
                })
            }
            ConstructedTransactionIntentRequest::CoinControl(details) => {
                let selected_outpoints = if details.action == CoinControlAction::ExtractRareSats {
                    if details.selected_outpoints.len() != 1
                        || transaction.input_outpoints.first() != details.selected_outpoints.first()
                    {
                        return Err(
                            "Rare-sat extraction intent must select its protected source as the first input"
                                .to_string(),
                        );
                    }
                    transaction.input_outpoints.clone()
                } else {
                    details.selected_outpoints
                };
                ConstructedTransactionIntent::CoinControl(CoinControlIntentDetails {
                    transaction,
                    action: details.action,
                    selected_outpoints,
                })
            }
            ConstructedTransactionIntentRequest::SmartSendWithSalvage(details) => {
                ConstructedTransactionIntent::SmartSendWithSalvage(
                    SmartSendWithSalvageIntentDetails {
                        transaction,
                        recipient: details.recipient,
                        amount_sats: details.amount_sats,
                        selected_outpoints: details.selected_outpoints,
                    },
                )
            }
        };
        self.validate_constructed_transaction_psbt(psbt, &intent)?;
        Ok(intent)
    }

    /// Revalidate an exact first-party construction at the final signing boundary.
    pub fn validate_constructed_transaction_psbt(
        &self,
        psbt: &Psbt,
        intent: &ConstructedTransactionIntent,
    ) -> Result<(), String> {
        if !self.asset_state_is_current() {
            return Err(
                "Asset classification is missing or stale for the current wallet state".to_string(),
            );
        }

        let transaction = match intent {
            ConstructedTransactionIntent::InscriptionTransfer(details) => &details.transaction,
            ConstructedTransactionIntent::Cpfp(details) => &details.transaction,
            ConstructedTransactionIntent::Cancel(details) => &details.transaction,
            ConstructedTransactionIntent::CoinControl(details) => &details.transaction,
            ConstructedTransactionIntent::SmartSendWithSalvage(details) => &details.transaction,
        };
        Self::validate_exact_transaction_template(psbt, transaction)?;

        match intent {
            ConstructedTransactionIntent::InscriptionTransfer(details) => {
                let recipient = Address::from_str(&details.recipient)
                    .map_err(|error| format!("Invalid inscription recipient: {error}"))?
                    .require_network(self.vault_wallet.network())
                    .map_err(|error| format!("Inscription recipient network mismatch: {error}"))?;
                let requested: std::collections::BTreeSet<_> =
                    details.inscription_ids.iter().cloned().collect();
                if requested.is_empty() || requested.len() != details.inscription_ids.len() {
                    return Err(
                        "Inscription transfer intent must contain unique inscription IDs"
                            .to_string(),
                    );
                }
                let actual = self.inscription_ids_in_inputs(psbt)?;
                if actual != requested {
                    return Err(
                        "Inscription inputs differ from the selected inscription intent"
                            .to_string(),
                    );
                }
                let analysis = self.analyze_psbt_with_wallet_context(psbt)?;
                for inscription_id in &requested {
                    let destination = analysis
                        .inscription_destinations
                        .get(inscription_id)
                        .ok_or_else(|| {
                            format!("Selected inscription {inscription_id} has no destination")
                        })?;
                    let vout = destination.vout.ok_or_else(|| {
                        format!("Selected inscription {inscription_id} would be burned")
                    })?;
                    let output = psbt
                        .unsigned_tx
                        .output
                        .get(usize::try_from(vout).map_err(|_| {
                            "Inscription destination output index is invalid".to_string()
                        })?)
                        .ok_or_else(|| "Inscription destination output is missing".to_string())?;
                    if output.script_pubkey != recipient.script_pubkey() {
                        return Err(format!(
                            "Selected inscription {inscription_id} does not land at the approved recipient"
                        ));
                    }
                }
                for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
                    if output.script_pubkey != recipient.script_pubkey()
                        && !self.owns_output_script(&output.script_pubkey)
                    {
                        return Err(format!(
                            "Inscription transfer contains an unapproved external output at index {index}"
                        ));
                    }
                }
            }
            ConstructedTransactionIntent::Cpfp(details) => {
                details
                    .requested_txid
                    .parse::<bitcoin::Txid>()
                    .map_err(|error| format!("Invalid requested CPFP txid: {error}"))?;
                let parent = details
                    .parent_txid
                    .parse::<bitcoin::Txid>()
                    .map_err(|error| format!("Invalid CPFP parent txid: {error}"))?;
                let anchor = details
                    .anchor_outpoint
                    .parse::<bitcoin::OutPoint>()
                    .map_err(|error| format!("Invalid CPFP anchor outpoint: {error}"))?;
                if anchor.txid != parent {
                    return Err("CPFP anchor does not belong to its approved parent".to_string());
                }
                if !psbt
                    .unsigned_tx
                    .input
                    .iter()
                    .any(|input| input.previous_output == anchor)
                {
                    return Err("CPFP transaction does not spend its approved anchor".to_string());
                }
                self.require_wallet_owned_outputs(psbt, "CPFP transaction")?;
            }
            ConstructedTransactionIntent::Cancel(details) => {
                let original_txid = details
                    .original_txid
                    .parse::<bitcoin::Txid>()
                    .map_err(|error| format!("Invalid cancellation txid: {error}"))?;
                let conflicts = details
                    .conflict_outpoints
                    .iter()
                    .map(|outpoint| {
                        outpoint
                            .parse::<bitcoin::OutPoint>()
                            .map_err(|error| format!("Invalid cancellation conflict: {error}"))
                    })
                    .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
                if conflicts.is_empty() || conflicts.len() != details.conflict_outpoints.len() {
                    return Err(
                        "Cancellation intent must contain unique conflicting inputs".to_string()
                    );
                }
                let actual = Self::input_outpoint_set(psbt);
                if !conflicts.iter().all(|outpoint| actual.contains(outpoint)) {
                    return Err(
                        "Cancellation transaction no longer conflicts with every approved original input"
                            .to_string(),
                    );
                }
                let target = self.cancellation_input_snapshot(original_txid)?;
                let target_inputs: std::collections::BTreeSet<_> = target
                    .ord_queries()
                    .into_iter()
                    .map(|(outpoint, _)| outpoint)
                    .collect();
                let approved_inputs: std::collections::BTreeSet<_> =
                    conflicts.iter().map(ToString::to_string).collect();
                if target_inputs != approved_inputs {
                    return Err(
                        "Cancellation conflicts do not match the approved pending payment".into(),
                    );
                }
                self.require_wallet_owned_outputs(psbt, "Cancellation transaction")?;
            }
            ConstructedTransactionIntent::CoinControl(details) => {
                if transaction.input_outpoints != details.selected_outpoints {
                    return Err(
                        "Coin-control inputs differ from the explicitly selected coins".to_string(),
                    );
                }
                let inputs = Self::input_outpoint_set(psbt);
                let has_inscription = inputs
                    .iter()
                    .any(|outpoint| self.signing_input_is_protected(outpoint));
                let has_runes = inputs
                    .iter()
                    .any(|outpoint| self.signing_input_has_runes(outpoint));
                match details.action {
                    CoinControlAction::Consolidate | CoinControlAction::Split => {
                        if has_inscription || has_runes {
                            return Err(
                                "Consolidate/split intent cannot spend a protected asset input"
                                    .to_string(),
                            );
                        }
                    }
                    CoinControlAction::Salvage => {
                        if !has_inscription || has_runes {
                            return Err(
                                "Salvage intent requires inscription inputs and forbids Rune inputs"
                                    .to_string(),
                            );
                        }
                        let analysis = self.analyze_psbt_with_wallet_context(psbt)?;
                        for destination in analysis.inscription_destinations.values() {
                            let vout = destination.vout.ok_or_else(|| {
                                "Salvage intent would burn an inscription".to_string()
                            })?;
                            let output =
                                psbt.unsigned_tx
                                    .output
                                    .get(usize::try_from(vout).map_err(|_| {
                                        "Salvage output index is invalid".to_string()
                                    })?)
                                    .ok_or_else(|| "Salvage output is missing".to_string())?;
                            if !self.owns_output_script(&output.script_pubkey) {
                                return Err(
                                    "Salvage intent would move an inscription outside the wallet"
                                        .to_string(),
                                );
                            }
                        }
                    }
                    CoinControlAction::ExtractRareSats => {
                        let source = psbt
                            .unsigned_tx
                            .input
                            .first()
                            .map(|input| input.previous_output)
                            .ok_or_else(|| {
                                "Rare-sat extraction transaction has no source input".to_string()
                            })?;
                        if !self.rare_sat_outpoints.contains_key(&source) {
                            return Err(
                                "Rare-sat extraction source is not classified as rare".to_string()
                            );
                        }
                        if has_runes {
                            return Err(
                                "Rare-sat extraction intent cannot spend Rune inputs".to_string()
                            );
                        }
                        if psbt.unsigned_tx.input.iter().skip(1).any(|input| {
                            self.inscribed_utxos.contains(&input.previous_output)
                                || self.outpoint_runes.contains_key(&input.previous_output)
                                || self.rare_sat_outpoints.contains_key(&input.previous_output)
                        }) {
                            return Err(
                                "Rare-sat extraction fee inputs must be verified clean BTC"
                                    .to_string(),
                            );
                        }
                        self.audit_rare_sat_flow(psbt)?;
                    }
                }
                self.require_wallet_owned_outputs(psbt, "Coin-control transaction")?;
            }
            ConstructedTransactionIntent::SmartSendWithSalvage(details) => {
                if transaction.input_outpoints != details.selected_outpoints {
                    return Err(
                        "Smart-send inputs differ from the constructed salvage plan".to_string()
                    );
                }
                let recipient = Address::from_str(&details.recipient)
                    .map_err(|error| format!("Invalid smart-send recipient: {error}"))?
                    .require_network(self.vault_wallet.network())
                    .map_err(|error| format!("Smart-send recipient network mismatch: {error}"))?;
                let recipient_outputs: Vec<_> = psbt
                    .unsigned_tx
                    .output
                    .iter()
                    .enumerate()
                    .filter(|(_, output)| output.script_pubkey == recipient.script_pubkey())
                    .collect();
                if recipient_outputs.len() != 1
                    || recipient_outputs[0].1.value.to_sat() != details.amount_sats
                {
                    return Err(
                        "Smart-send recipient output differs from the requested payment"
                            .to_string(),
                    );
                }
                for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
                    if output.script_pubkey != recipient.script_pubkey()
                        && !self.owns_output_script(&output.script_pubkey)
                    {
                        return Err(format!(
                            "Smart-send contains an unapproved external output at index {index}"
                        ));
                    }
                }
                let inputs = Self::input_outpoint_set(psbt);
                if inputs
                    .iter()
                    .any(|outpoint| self.signing_input_has_runes(outpoint))
                {
                    return Err("Smart-send salvage cannot spend Rune inputs".to_string());
                }
                let analysis = self.analyze_psbt_with_wallet_context(psbt)?;
                for inscription_id in self.inscription_ids_in_inputs(psbt)? {
                    let destination = analysis
                        .inscription_destinations
                        .get(&inscription_id)
                        .ok_or_else(|| {
                            format!("Salvaged inscription {inscription_id} has no destination")
                        })?;
                    let vout = destination.vout.ok_or_else(|| {
                        format!("Smart-send would burn inscription {inscription_id}")
                    })?;
                    let output = psbt
                        .unsigned_tx
                        .output
                        .get(
                            usize::try_from(vout).map_err(|_| {
                                "Smart-send inscription output is invalid".to_string()
                            })?,
                        )
                        .ok_or_else(|| "Smart-send inscription output is missing".to_string())?;
                    if !self.owns_output_script(&output.script_pubkey) {
                        return Err(format!(
                            "Smart-send would move inscription {inscription_id} outside the wallet"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
