//! Core wallet construction and stateful operations.
//!
//! This module contains the `WalletBuilder` entrypoint plus the primary
//! `ZincWallet` runtime used by both native Rust and WASM bindings.

use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_chain::Merge;

use bdk_wallet::descriptor::{Descriptor, DescriptorPublicKey, IntoWalletDescriptor};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::address::{AddressType, NetworkUnchecked};
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Amount, FeeRate, Network, Sequence, Transaction};
// use bitcoin::PsbtSighashType; // Failed
use crate::backend_error::{
    is_ambiguous_esplora_broadcast, is_duplicate_esplora_broadcast, BackendFailureV1,
    BackendOperationV1,
};
use crate::error::ZincError;
use crate::keys::ZincMnemonic;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

const LOG_TARGET_BUILDER: &str = "zinc_core::builder";

fn serialize_backend_failure(failure: &BackendFailureV1) -> String {
    serde_json::to_string(failure).unwrap_or_else(|_| {
        "{\"version\":1,\"dependency\":\"esplora\",\"operation\":\"sync\",\"category\":\"unknown\"}".to_string()
    })
}

fn serialize_ord_error(error: crate::ordinals::OrdError) -> String {
    match error {
        crate::ordinals::OrdError::Backend(failure) => serialize_backend_failure(&failure),
        other => other.to_string(),
    }
}

/// Broadcast one exact transaction and reconcile only outcomes that may have
/// occurred after the upstream accepted it. No second broadcast is performed.
pub(crate) async fn broadcast_esplora_transaction<S: esplora_client::Sleeper>(
    client: &esplora_client::AsyncClient<S>,
    tx: &Transaction,
) -> Result<bitcoin::Txid, BackendFailureV1> {
    let txid = tx.compute_txid();
    match client.broadcast(tx).await {
        Ok(()) => Ok(txid),
        Err(error) if is_duplicate_esplora_broadcast(&error) => Ok(txid),
        Err(error) if is_ambiguous_esplora_broadcast(&error) => match client.get_tx(&txid).await {
            Ok(Some(found)) if found.compute_txid() == txid => Ok(txid),
            _ => Err(BackendFailureV1::from_esplora_broadcast(&error)),
        },
        Err(error) => Err(BackendFailureV1::from_esplora_broadcast(&error)),
    }
}

/// Platform-safe current-time-in-seconds for BDK sync request start times.
///
/// `FullScanRequest::builder()` (the parameterless variant) calls
/// `std::time::UNIX_EPOCH.elapsed()` internally, which panics on
/// `wasm32-unknown-unknown` with "time not implemented on this platform".
/// This helper provides the same value via `js_sys::Date::now()` on WASM
/// and the standard library on native targets.
pub(crate) fn wasm_now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_secs()
    }
}

fn verify_external_input_signatures(psbt: &Psbt, input_index: usize) -> Result<(), String> {
    use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache};

    let input = psbt
        .inputs
        .get(input_index)
        .ok_or_else(|| format!("Security Violation: input #{input_index} is missing"))?;
    let prevout = psbt
        .spend_utxo(input_index)
        .map_err(|e| format!("Security Violation: input #{input_index} has no spend UTXO: {e}"))?;
    let secp = Secp256k1::verification_only();
    let mut verified_count = 0usize;
    // The signature's own mode establishes what it actually commits to. It
    // must also equal the mode in the caller-approved PSBT (including the
    // standard absent-field default); returned metadata cannot redefine it.
    let expected_sighash = input.sighash_type.map_or(
        u32::from(!prevout.script_pubkey.is_p2tr()),
        bitcoin::psbt::PsbtSighashType::to_u32,
    );
    let require_approved_sighash = |actual: u32| -> Result<(), String> {
        if actual != expected_sighash {
            return Err(format!(
                "Security Violation: input #{input_index} signature does not match approved sighash {expected_sighash:#04x}"
            ));
        }
        Ok(())
    };
    let nested_redeem = input.redeem_script.as_ref().filter(|script| {
        prevout.script_pubkey.is_p2sh()
            && script.is_p2wpkh()
            && script.to_p2sh() == prevout.script_pubkey
    });
    if let Some(script_sig) = input.final_script_sig.as_ref().filter(|s| !s.is_empty()) {
        let redeem = nested_redeem.ok_or_else(|| {
            format!("Security Violation: input #{input_index} has an unsupported final scriptSig")
        })?;
        let push = bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec())
            .map_err(|_| "Security Violation: Invalid nested witness program".to_string())?;
        let expected = bitcoin::script::Builder::new()
            .push_slice(push)
            .into_script();
        if *script_sig != expected {
            return Err(format!(
                "Security Violation: input #{input_index} final scriptSig changed the approved redeem script"
            ));
        }
    }
    if input.final_script_witness.is_some()
        && nested_redeem.is_some()
        && input
            .final_script_sig
            .as_ref()
            .is_none_or(|script| script.is_empty())
    {
        return Err(format!(
            "Security Violation: input #{input_index} finalized nested witness is missing its redeem script"
        ));
    }

    if let Some(signature) = input.tap_key_sig {
        require_approved_sighash(u32::from(signature.sighash_type as u8))?;
        if !prevout.script_pubkey.is_p2tr() {
            return Err(format!(
                "Security Violation: input #{input_index} has a Taproot key signature for a non-P2TR prevout"
            ));
        }
        let output_key = XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..34])
            .map_err(|e| format!("Security Violation: invalid P2TR output key: {e}"))?;
        let spend_utxos = (0..psbt.inputs.len())
            .map(|index| psbt.spend_utxo(index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Security Violation: missing Taproot prevout: {e}"))?;
        let prevouts = if (signature.sighash_type as u8) & 0x80 != 0 {
            Prevouts::One(input_index, prevout)
        } else {
            Prevouts::All(&spend_utxos)
        };
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(input_index, &prevouts, signature.sighash_type)
            .map_err(|e| format!("Security Violation: Taproot sighash failed: {e}"))?;
        let message = Message::from_digest(sighash.to_byte_array());
        secp.verify_schnorr(&signature.signature, &message, &output_key)
            .map_err(|_| {
                format!("Security Violation: input #{input_index} has an invalid Taproot signature")
            })?;
        verified_count += 1;
    }

    if !input.tap_script_sigs.is_empty() {
        return Err(format!(
            "Security Violation: input #{input_index} uses unsupported external Taproot script-path signatures"
        ));
    }

    for (pubkey, signature) in &input.partial_sigs {
        require_approved_sighash(signature.sighash_type as u32)?;
        let signing_script = if prevout.script_pubkey.is_p2wpkh()
            || prevout.script_pubkey.is_p2pkh()
        {
            &prevout.script_pubkey
        } else if prevout.script_pubkey.is_p2sh()
            && input
                .redeem_script
                .as_ref()
                .is_some_and(|script| script.is_p2wpkh())
        {
            let redeem_script = input.redeem_script.as_ref().expect("checked redeem script");
            if redeem_script.to_p2sh() != prevout.script_pubkey {
                return Err(format!(
                    "Security Violation: input #{input_index} redeem script is not authorized by the prevout"
                ));
            }
            redeem_script
        } else {
            return Err(format!(
                "Security Violation: input #{input_index} uses unsupported external ECDSA script type"
            ));
        };
        let expected_script = if signing_script.is_p2pkh() {
            bitcoin::ScriptBuf::new_p2pkh(&pubkey.pubkey_hash())
        } else {
            bitcoin::ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().map_err(|error| {
                format!("Security Violation: uncompressed external pubkey: {error}")
            })?)
        };
        if expected_script.as_script() != signing_script.as_script() {
            return Err(format!(
                "Security Violation: input #{input_index} ECDSA pubkey is not authorized by the prevout"
            ));
        }
        let mut signature_psbt = psbt.clone();
        signature_psbt.inputs[input_index].sighash_type = Some(signature.sighash_type.into());
        let (message, _) = signature_psbt
            .sighash_ecdsa(input_index, &mut SighashCache::new(&psbt.unsigned_tx))
            .map_err(|e| format!("Security Violation: ECDSA sighash failed: {e}"))?;
        secp.verify_ecdsa(&message, &signature.signature, &pubkey.inner)
            .map_err(|_| {
                format!("Security Violation: input #{input_index} has an invalid ECDSA signature")
            })?;
        verified_count += 1;
    }

    if let Some(witness) = &input.final_script_witness {
        let items: Vec<&[u8]> = witness.iter().collect();
        if prevout.script_pubkey.is_p2tr() && items.len() == 1 {
            let signature = bitcoin::taproot::Signature::from_slice(items[0]).map_err(|e| {
                format!("Security Violation: invalid finalized Taproot signature: {e}")
            })?;
            require_approved_sighash(u32::from(signature.sighash_type as u8))?;
            let output_key =
                XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..34])
                    .map_err(|e| format!("Security Violation: invalid P2TR output key: {e}"))?;
            let spend_utxos = (0..psbt.inputs.len())
                .map(|index| psbt.spend_utxo(index))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Security Violation: missing Taproot prevout: {e}"))?;
            let prevouts = if (signature.sighash_type as u8) & 0x80 != 0 {
                Prevouts::One(input_index, prevout)
            } else {
                Prevouts::All(&spend_utxos)
            };
            let sighash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(input_index, &prevouts, signature.sighash_type)
                .map_err(|e| format!("Security Violation: Taproot sighash failed: {e}"))?;
            let message = Message::from_digest(sighash.to_byte_array());
            secp.verify_schnorr(&signature.signature, &message, &output_key)
                .map_err(|_| {
                    format!("Security Violation: input #{input_index} has an invalid finalized Taproot signature")
                })?;
            verified_count += 1;
        } else if (prevout.script_pubkey.is_p2wpkh()
            || (prevout.script_pubkey.is_p2sh()
                && input
                    .redeem_script
                    .as_ref()
                    .is_some_and(|script| script.is_p2wpkh())))
            && items.len() == 2
        {
            let signature = bitcoin::ecdsa::Signature::from_slice(items[0]).map_err(|e| {
                format!("Security Violation: invalid finalized ECDSA signature: {e}")
            })?;
            require_approved_sighash(signature.sighash_type as u32)?;
            let pubkey = bitcoin::PublicKey::from_slice(items[1])
                .map_err(|e| format!("Security Violation: invalid finalized ECDSA pubkey: {e}"))?;
            let signing_script = input
                .redeem_script
                .as_ref()
                .filter(|_| prevout.script_pubkey.is_p2sh())
                .unwrap_or(&prevout.script_pubkey);
            if prevout.script_pubkey.is_p2sh() && signing_script.to_p2sh() != prevout.script_pubkey
            {
                return Err(format!(
                    "Security Violation: input #{input_index} finalized redeem script is not authorized by the prevout"
                ));
            }
            let expected_script =
                bitcoin::ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().map_err(|e| {
                    format!("Security Violation: uncompressed finalized pubkey: {e}")
                })?);
            if expected_script.as_script() != signing_script.as_script() {
                return Err(format!(
                    "Security Violation: input #{input_index} finalized pubkey is not authorized by the prevout"
                ));
            }
            let mut signature_psbt = psbt.clone();
            signature_psbt.inputs[input_index].sighash_type = Some(signature.sighash_type.into());
            let (message, _) = signature_psbt
                .sighash_ecdsa(input_index, &mut SighashCache::new(&psbt.unsigned_tx))
                .map_err(|e| format!("Security Violation: ECDSA sighash failed: {e}"))?;
            secp.verify_ecdsa(&message, &signature.signature, &pubkey.inner)
                .map_err(|_| {
                    format!("Security Violation: input #{input_index} has an invalid finalized ECDSA signature")
                })?;
            verified_count += 1;
        } else {
            return Err(format!(
                "Security Violation: input #{input_index} has an unsupported finalized witness"
            ));
        }
    }

    if verified_count == 0 {
        return Err(format!(
            "Security Violation: Required input #{input_index} has no cryptographically verifiable signature"
        ));
    }
    Ok(())
}

/// One inscription-reveal leaf the wallet may sign on one input: it pushes the
/// active reveal key, the control block commits it to the prevout's output
/// key, and the prevout is a wallet UTXO or the leaf carries an ord envelope.
#[derive(Debug, Clone)]
pub(crate) struct ApprovedRevealLeaf {
    pub input_index: usize,
    pub pubkey: bitcoin::secp256k1::XOnlyPublicKey,
    pub script: bitcoin::ScriptBuf,
    pub leaf_version: bitcoin::taproot::LeafVersion,
    pub control_block: bitcoin::taproot::ControlBlock,
}

/// A batch input resolved to one approved reveal leaf and the wallet key path
/// that signs it.
#[derive(Debug, Clone)]
pub(crate) struct BatchRevealInput {
    pub leaf: ApprovedRevealLeaf,
    pub derivation_path: String,
}

/// Optional controls for PSBT signing behavior.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignOptions {
    /// Restrict signing to specific input indices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_inputs: Option<Vec<usize>>,
    /// Optional exact address constraint for every selected input. These only
    /// narrow already-owned signing operations; addresses never grant ownership.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_addresses: Option<Vec<SigningAddressConstraintV1>>,
    /// Override the PSBT sighash type as raw `u8`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sighash: Option<u8>,
    /// If true, finalize the PSBT after signing (for internal wallet use).
    /// Defaults to false for dApp/marketplace compatibility.
    #[serde(default)]
    pub finalize: bool,
}

/// Caller-declared address for one selected input, checked against its prevout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningAddressConstraintV1 {
    pub input_index: usize,
    pub address: String,
}

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Strongly-typed 64-byte seed material used by canonical constructors.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Seed64([u8; 64]);

impl std::fmt::Debug for Seed64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seed64([REDACTED])")
    }
}

impl Seed64 {
    /// Create a seed wrapper from a 64-byte array.
    #[must_use]
    pub const fn from_array(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Seed64 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Seed64 {
    type Error = ZincError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; 64] = value.try_into().map_err(|_| {
            ZincError::ConfigError(format!(
                "Invalid seed length: {}. Expected 64 bytes.",
                value.len()
            ))
        })?;
        Ok(Self(array))
    }
}

/// Convert a possibly-fractional sat/vB fee rate into a [`FeeRate`] without
/// losing sub-sat precision (1 sat/vB = 250 sat/kwu). Rounds up at kwu
/// granularity, so the effective rate never falls below the requested one.
pub fn fee_rate_from_sat_per_vb_f64(rate_sat_vb: f64) -> Result<FeeRate, ZincError> {
    if !rate_sat_vb.is_finite() || rate_sat_vb <= 0.0 || rate_sat_vb > 100_000.0 {
        return Err(ZincError::ConfigError(format!(
            "Invalid fee rate: {rate_sat_vb} sat/vB"
        )));
    }
    // The range check above proves this conversion is positive and bounded by
    // 25,000,000, well inside the exact integer range of both f64 and u64.
    #[allow(clippy::cast_sign_loss)]
    let sats_per_kwu = (rate_sat_vb * 250.0).ceil() as u64;
    Ok(FeeRate::from_sat_per_kwu(sats_per_kwu))
}

/// Fee in sats for a transaction of `vsize` vbytes at `rate`, rounding up at
/// kwu precision instead of re-rounding the rate to whole sat/vB.
#[must_use]
pub fn fee_for_vsize(rate: FeeRate, vsize: u64) -> u64 {
    rate.fee_vb(vsize).map_or(u64::MAX, Amount::to_sat)
}

/// Absolute component of the fail-closed absurd-fee ceiling.
pub const ABSURD_FEE_SATS: u64 = 1_000_000;
/// Rate component of the fail-closed absurd-fee ceiling.
pub const ABSURD_FEE_RATE_SAT_VB: u64 = 5_000;
/// Absolute ceiling used only when a signed size cannot be estimated.
pub const ABSURD_UNESTIMATED_FEE_SATS: u64 = 10_000_000;
/// Maximum age of the chain and Ordinals observations used for Companion review.
pub const MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS: u64 = 120;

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

/// Address derivation mode for a wallet account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressScheme {
    /// Single-wallet mode (taproot only).
    Unified,
    /// Two-wallet mode (taproot + payment).
    Dual,
}

/// Payment address branch type used in dual-scheme mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum PaymentAddressType {
    /// BIP84 native segwit (bech32 `bc1q...` / `tb1q...`).
    #[default]
    NativeSegwit,
    /// BIP49 nested segwit (P2SH `3...` / `2...`).
    NestedSegwit,
    /// BIP44 legacy P2PKH (`1...` / `m|n...`).
    Legacy,
}

impl PaymentAddressType {
    #[must_use]
    pub fn purpose(self) -> u32 {
        match self {
            Self::NativeSegwit => 84,
            Self::NestedSegwit => 49,
            Self::Legacy => 44,
        }
    }
}

/// Logical account mapping mode for descriptor derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum DerivationMode {
    /// Traditional account derivation: account=N, address index=0.
    #[default]
    Account,
    /// Index-style derivation: account=0, address index=N.
    Index,
}

/// Public, seed-recomputed material for one explicitly selected Companion account.
///
/// Callers cannot construct or mutate trusted export material:
///
/// ```compile_fail
/// use zinc_core::CompanionPublicAccountExport;
/// fn substitute(mut export: CompanionPublicAccountExport) {
///     export.account_index = 7;
/// }
/// ```
pub struct CompanionPublicAccountExport {
    /// Logical account selected by the Mobile user.
    account_index: u32,
    /// Master fingerprint used only as a descriptor-routing hint.
    master_fingerprint: [u8; 4],
    /// Checksummed BIP-86 external descriptor.
    taproot_external_descriptor: String,
    /// Checksummed BIP-86 internal descriptor.
    taproot_internal_descriptor: String,
    /// Mandatory checksummed BIP-84 external descriptor.
    payment_external_descriptor: String,
    /// Mandatory checksummed BIP-84 internal descriptor.
    payment_internal_descriptor: String,
    /// Full addresses independently derived from the four descriptors, in slot order.
    verification_addresses: Vec<String>,
}

impl CompanionPublicAccountExport {
    /// Logical account selected by the Mobile user.
    #[must_use]
    pub const fn account_index(&self) -> u32 {
        self.account_index
    }

    /// Master fingerprint used only as a descriptor-routing hint.
    #[must_use]
    pub const fn master_fingerprint(&self) -> &[u8; 4] {
        &self.master_fingerprint
    }

    /// Checksummed BIP-86 external descriptor.
    #[must_use]
    pub fn taproot_external_descriptor(&self) -> &str {
        &self.taproot_external_descriptor
    }

    /// Checksummed BIP-86 internal descriptor.
    #[must_use]
    pub fn taproot_internal_descriptor(&self) -> &str {
        &self.taproot_internal_descriptor
    }

    /// Mandatory checksummed BIP-84 external descriptor.
    #[must_use]
    pub fn payment_external_descriptor(&self) -> &str {
        &self.payment_external_descriptor
    }

    /// Mandatory checksummed BIP-84 internal descriptor.
    #[must_use]
    pub fn payment_internal_descriptor(&self) -> &str {
        &self.payment_internal_descriptor
    }

    /// Full addresses independently derived from descriptors, in slot order.
    #[must_use]
    pub fn verification_addresses(&self) -> &[String] {
        &self.verification_addresses
    }
}

impl Drop for CompanionPublicAccountExport {
    fn drop(&mut self) {
        self.master_fingerprint.zeroize();
        self.taproot_external_descriptor.zeroize();
        self.taproot_internal_descriptor.zeroize();
        self.payment_external_descriptor.zeroize();
        self.payment_internal_descriptor.zeroize();
        self.verification_addresses.zeroize();
    }
}

/// Descriptor branch proven by the unlocked wallet for one Companion fact.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompanionRoutineDescriptorSlot {
    /// BIP-86 external/receive branch.
    TaprootExternal,
    /// BIP-86 internal/change branch.
    TaprootInternal,
    /// BIP-84 external/receive branch.
    PaymentExternal,
    /// BIP-84 internal/change branch.
    PaymentInternal,
}

/// One clean, currently unspent input proven by the unlocked seed wallet.
pub struct CompanionRoutineInputFact {
    outpoint: bitcoin::OutPoint,
    txout: bitcoin::TxOut,
    slot: CompanionRoutineDescriptorSlot,
    derivation_index: u32,
}

impl CompanionRoutineInputFact {
    /// Exact outpoint requested by the canonical PSBT.
    #[must_use]
    pub const fn outpoint(&self) -> bitcoin::OutPoint {
        self.outpoint
    }

    /// Exact wallet-owned output from the current BDK UTXO set.
    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }

    /// Seed-derived descriptor branch that owns the output.
    #[must_use]
    pub const fn slot(&self) -> CompanionRoutineDescriptorSlot {
        self.slot
    }

    /// Logical descriptor index used by the Companion public bundle.
    #[must_use]
    pub const fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

/// One wallet-owned internal output proven directly from the exact PSBT.
pub struct CompanionRoutineChangeFact {
    vout: u32,
    slot: CompanionRoutineDescriptorSlot,
    derivation_index: u32,
}

impl CompanionRoutineChangeFact {
    /// Exact transaction output index.
    #[must_use]
    pub const fn vout(&self) -> u32 {
        self.vout
    }

    /// Seed-derived internal descriptor branch that owns the output.
    #[must_use]
    pub const fn slot(&self) -> CompanionRoutineDescriptorSlot {
        self.slot
    }

    /// Logical descriptor index used by the Companion public bundle.
    #[must_use]
    pub const fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

/// One selected inscription resolved against the wallet's current verified
/// Ordinals state and owned BDK output set.
#[derive(Clone, PartialEq, Eq)]
pub struct InscriptionTransferInputFact {
    inscription_id: String,
    satpoint: crate::ordinals::types::Satpoint,
    txout: bitcoin::TxOut,
}

impl InscriptionTransferInputFact {
    #[must_use]
    pub fn inscription_id(&self) -> &str {
        &self.inscription_id
    }

    #[must_use]
    pub const fn satpoint(&self) -> &crate::ordinals::types::Satpoint {
        &self.satpoint
    }

    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }
}

/// One confirmed, wallet-owned, asset-free output eligible to pay transfer fees.
#[derive(Clone, PartialEq, Eq)]
pub struct InscriptionTransferFeeInputFact {
    outpoint: bitcoin::OutPoint,
    txout: bitcoin::TxOut,
}

impl InscriptionTransferFeeInputFact {
    #[must_use]
    pub const fn outpoint(&self) -> bitcoin::OutPoint {
        self.outpoint
    }

    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }
}

/// Coherent native construction inputs for an inscription transfer.
///
/// The private fields prevent webview data from masquerading as a verified
/// wallet snapshot. Callers must re-check it against the wallet before
/// publishing a constructed result.
pub struct InscriptionTransferConstructionSnapshot {
    account_generation: u64,
    chain_state_generation: u64,
    inscriptions: Vec<InscriptionTransferInputFact>,
    fee_inputs: Vec<InscriptionTransferFeeInputFact>,
}

impl InscriptionTransferConstructionSnapshot {
    #[must_use]
    pub const fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    #[must_use]
    pub fn inscriptions(&self) -> &[InscriptionTransferInputFact] {
        &self.inscriptions
    }

    #[must_use]
    pub fn fee_inputs(&self) -> &[InscriptionTransferFeeInputFact] {
        &self.fee_inputs
    }
}

/// Coherent phone-wallet facts for one exact routine PSBT.
///
/// This type has no public constructor and cannot be cloned, debugged, or
/// serialized. It is minted only after the unlocked seed wallet proves the
/// active account, fresh matching chain/Ordinals generations, clean inputs,
/// and descriptor-owned internal outputs.
///
/// ```compile_fail
/// use zinc_core::CompanionRoutineWalletSnapshot;
/// fn fabricate() -> CompanionRoutineWalletSnapshot {
///     CompanionRoutineWalletSnapshot {
///         observed_at_unix: 0,
///         tip_hash: [0; 32],
///         chain_state_generation: 0,
///         inputs: vec![],
///         change_outputs: vec![],
///         protected_preview_ids: vec![],
///     }
/// }
/// ```
pub struct CompanionRoutineWalletSnapshot {
    observed_at_unix: u64,
    tip_hash: [u8; 32],
    chain_state_generation: u64,
    inputs: Vec<CompanionRoutineInputFact>,
    change_outputs: Vec<CompanionRoutineChangeFact>,
    protected_preview_ids: Vec<String>,
}

impl CompanionRoutineWalletSnapshot {
    /// Oldest authoritative observation used by this coherent snapshot.
    #[must_use]
    pub const fn observed_at_unix(&self) -> u64 {
        self.observed_at_unix
    }

    /// Current wallet-chain tip bound to the snapshot.
    #[must_use]
    pub const fn tip_hash(&self) -> &[u8; 32] {
        &self.tip_hash
    }

    /// Exact BDK generation classified by the Ordinals result.
    #[must_use]
    pub const fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    /// Clean input facts in exact PSBT input order.
    #[must_use]
    pub fn inputs(&self) -> &[CompanionRoutineInputFact] {
        &self.inputs
    }

    /// Wallet-owned internal outputs in transaction order.
    #[must_use]
    pub fn change_outputs(&self) -> &[CompanionRoutineChangeFact] {
        &self.change_outputs
    }

    /// Canonical IDs for up to three protected inscriptions which the exact
    /// transaction does not spend. The list is sorted and comes only from the
    /// phone's coherent Ordinals snapshot for this active account.
    #[must_use]
    pub fn protected_preview_ids(&self) -> &[String] {
        &self.protected_preview_ids
    }
}

impl Drop for CompanionRoutineWalletSnapshot {
    fn drop(&mut self) {
        self.tip_hash.zeroize();
        self.protected_preview_ids.zeroize();
    }
}

/// Operational mode for the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    /// Full signing capabilities with stored seed.
    Seed,
    /// Watch-only mode (public descriptors only).
    Watch,
}

/// Controls for address discovery and sync behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanPolicy {
    /// Number of consecutive unused addresses to skip before stopping scan.
    pub account_gap_limit: u32,
    /// Constant number of addresses to scan regardless of activity.
    pub address_scan_depth: u32,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            account_gap_limit: 20,
            address_scan_depth: 1,
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WasmSleeper;

#[cfg(target_arch = "wasm32")]
pub struct WasmSleep(gloo_timers::future::TimeoutFuture);

#[cfg(target_arch = "wasm32")]
impl std::future::Future for WasmSleep {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

#[cfg(target_arch = "wasm32")]
// SAFETY: WASM is single-threaded, so we can safely implement Send
#[allow(unsafe_code)]
unsafe impl Send for WasmSleep {}

#[cfg(target_arch = "wasm32")]
impl esplora_client::Sleeper for WasmSleeper {
    fn before_request(
        url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(crate::backend_pacing::before_request(url))
    }
    fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
        crate::backend_pacing::after_response(url, status, retry_after);
    }
    type Sleep = WasmSleep;
    fn sleep(dur: std::time::Duration) -> Self::Sleep {
        WasmSleep(gloo_timers::future::TimeoutFuture::new(
            dur.as_millis() as u32
        ))
    }
}

#[cfg(target_arch = "wasm32")]
pub type SyncSleeper = WasmSleeper;

/// Native async sleeper used by Esplora clients on non-WASM targets.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

#[cfg(not(target_arch = "wasm32"))]
impl esplora_client::Sleeper for TokioSleeper {
    fn before_request(
        url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(crate::backend_pacing::before_request(url))
    }
    fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
        crate::backend_pacing::after_response(url, status, retry_after);
    }
    type Sleep = tokio::time::Sleep;
    fn sleep(dur: std::time::Duration) -> Self::Sleep {
        tokio::time::sleep(dur)
    }
}

/// Platform-specific async sleeper used for sync calls.
#[cfg(not(target_arch = "wasm32"))]
pub type SyncSleeper = TokioSleeper;

/// Zinc owns operation-level retries and provider failover. Keep the Esplora
/// client itself single-attempt so one logical attempt cannot silently expand
/// into the crate default of seven HTTP requests.
const ESPLORA_INTERNAL_MAX_RETRIES: usize = 0;
const ESPLORA_REQUEST_TIMEOUT_SECS: u64 = 20;

pub(crate) fn configured_esplora_client(
    esplora_url: &str,
) -> Result<esplora_client::AsyncClient<SyncSleeper>, esplora_client::Error> {
    esplora_client::Builder::new(esplora_url.trim_end_matches('/'))
        // A completed wallet refresh must consult the backend even when a
        // browser cached an empty history moments earlier. Revalidation keeps
        // conditional HTTP responses available without accepting fresh cached
        // chain state as a new synchronization result.
        .header("Cache-Control", "no-cache")
        .max_retries(ESPLORA_INTERNAL_MAX_RETRIES)
        .timeout(ESPLORA_REQUEST_TIMEOUT_SECS)
        .build_async_with_sleeper::<SyncSleeper>()
}

/// Return the current UNIX epoch seconds for the active target.
pub fn now_unix() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Represents the cryptographic identity of the wallet.
pub enum WalletKind {
    /// Full signing capability with master private key.
    Seed {
        /// Master extended private key derived from the seed.
        master_xprv: bdk_wallet::bitcoin::bip32::Xpriv,
    },
    /// Hardware/watch-only wallet constructed from public descriptors.
    Hardware {
        /// The 4-byte master fingerprint of the hardware device.
        fingerprint: [u8; 4],
        /// External taproot descriptor for public key derivation.
        taproot_external: String,
        /// Optional external payment descriptor for public key derivation.
        payment_external: Option<String>,
    },
    /// Read-only capability bound to a single tracked address.
    WatchAddress(Address),
}

impl std::fmt::Debug for WalletKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seed { .. } => f
                .debug_struct("Seed")
                .field("master_xprv", &"[REDACTED]")
                .finish(),
            Self::Hardware {
                fingerprint,
                payment_external,
                ..
            } => f
                .debug_struct("Hardware")
                .field("fingerprint", fingerprint)
                .field("taproot_external", &"[REDACTED]")
                .field(
                    "payment_external",
                    &payment_external.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::WatchAddress(addr) => f.debug_tuple("WatchAddress").field(addr).finish(),
        }
    }
}

impl Drop for WalletKind {
    fn drop(&mut self) {
        if let Self::Seed { master_xprv } = self {
            master_xprv.private_key.non_secure_erase();
        }
    }
}

fn public_descriptor_from_secret(
    secret_descriptor: Zeroizing<String>,
    network: Network,
) -> Result<String, String> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let (descriptor, _) = secret_descriptor
        .as_str()
        .into_wallet_descriptor(&secp, network.into())
        .map_err(|_| "Failed to derive public wallet descriptor".to_string())?;
    Ok(descriptor.to_string())
}

impl WalletKind {
    /// Returns true if this identity is read-only.
    #[must_use]
    pub fn is_watch(&self) -> bool {
        !matches!(self, Self::Seed { .. })
    }

    /// Derive external and internal descriptor strings for the vault and optional payment keychains.
    /// Returns (`vault_external`, `vault_internal`, `payment_external`, `payment_internal`).
    fn derive_descriptors(
        &self,
        scheme: AddressScheme,
        payment_type: PaymentAddressType,
        network: Network,
        account: u32,
        fixed_index: Option<u32>,
    ) -> Result<(String, String, Option<String>, Option<String>), String> {
        let coin_type = u32::from(network != Network::Bitcoin);

        match self {
            Self::Seed {
                master_xprv: master,
            } => {
                let layout = standard_signing_layout(scheme, DerivationMode::Account, payment_type);
                let descriptor = |branch: crate::layout::BranchSpec, chain| {
                    let path = Zeroizing::new(format!(
                        "{master}/{}'/{coin_type}'/{account}'",
                        branch.purpose
                    ));
                    public_descriptor_from_secret(
                        Zeroizing::new(branch.script.descriptor_at(
                            path.as_str(),
                            chain,
                            fixed_index,
                        )),
                        network,
                    )
                };
                let vault_ext = descriptor(layout.vault, 0)?;
                let vault_int = descriptor(layout.vault, 1)?;
                let (pay_ext, pay_int) = if let Some(branch) = layout.payment {
                    (Some(descriptor(branch, 0)?), Some(descriptor(branch, 1)?))
                } else {
                    (None, None)
                };
                Ok((vault_ext, vault_int, pay_ext, pay_int))
            }
            Self::Hardware {
                taproot_external,
                payment_external,
                ..
            } => {
                // For hardware wallets, we assume the provided descriptors are already at the account level.
                Ok((
                    taproot_external.clone(),
                    taproot_external.replace("/0/*", "/1/*"),
                    payment_external.clone(),
                    payment_external.as_ref().map(|e| e.replace("/0/*", "/1/*")),
                ))
            }
            Self::WatchAddress(address) => {
                let descriptor = taproot_watch_descriptor(address)
                    .expect("watch-address identity must hold a validated taproot address");
                Ok((descriptor.clone(), descriptor, None, None))
            }
        }
    }
}

fn validate_public_hardware_descriptor(label: &str, descriptor: &str) -> Result<(), String> {
    descriptor
        .parse::<Descriptor<DescriptorPublicKey>>()
        .map_err(|_| {
            format!("{label} hardware descriptor must be valid and contain public keys only")
        })?;
    Ok(())
}

fn validate_public_hardware_descriptors(
    taproot_external: &str,
    taproot_internal: &str,
    payment_external: Option<&str>,
    payment_internal: Option<&str>,
) -> Result<(), String> {
    validate_public_hardware_descriptor("taproot external", taproot_external)?;
    validate_public_hardware_descriptor("taproot internal", taproot_internal)?;
    if let Some(descriptor) = payment_external {
        validate_public_hardware_descriptor("payment external", descriptor)?;
    }
    if let Some(descriptor) = payment_internal {
        validate_public_hardware_descriptor("payment internal", descriptor)?;
    }
    Ok(())
}

/// Stateful wallet runtime that owns account wallets and safety state.
pub struct ZincWallet {
    pub(crate) activity_pager: Option<crate::activity::ActivityPager>,
    pub(crate) activity_serial: u64,
    pub(crate) activity_first_page: Option<crate::history::TransactionPage>,
    pub(crate) activity_pages: std::collections::BTreeMap<String, crate::history::TransactionPage>,
    pub(crate) current_state: Option<crate::current_state::CurrentStateSnapshot>,
    pub(crate) idle_refresh: crate::idle_refresh::IdleRefreshState,
    pub(crate) dapp_read_generation: u64,
    pub(crate) authorization_reviews:
        std::collections::BTreeMap<String, crate::sale::authorization::VerifiedAuthorizationBatch>,
    pub(crate) sale_reviews: std::collections::BTreeMap<String, crate::sale::VerifiedSaleBatch>,
    pub(crate) purchase_reviews:
        std::collections::BTreeMap<String, crate::purchase::VerifiedPurchaseReview>,
    pub(crate) generic_reviews:
        std::collections::BTreeMap<String, crate::purchase::VerifiedGenericReview>,
    pub(crate) generic_review_captures: std::collections::BTreeMap<String, (String, u64)>,
    // We use Option for payment_wallet to support Unified mode (where only taproot exists)
    // In Unified mode, payment calls are routed to taproot.
    /// Taproot wallet (always present).
    pub(crate) vault_wallet: Wallet,
    /// Optional payment wallet used in dual-account scheme.
    pub(crate) payment_wallet: Option<Wallet>,
    /// Current address scheme in use.
    pub(crate) scheme: AddressScheme,
    /// Account derivation mode.
    pub(crate) derivation_mode: DerivationMode,
    /// Payment branch address type (used in dual scheme).
    pub(crate) payment_address_type: PaymentAddressType,
    // Store original loaded changesets to merge with staged changes for full persistence
    /// Loaded taproot changeset baseline used for persistence merges.
    pub(crate) loaded_vault_changeset: bdk_wallet::ChangeSet,
    /// Loaded payment changeset baseline used for persistence merges.
    pub(crate) loaded_payment_changeset: Option<bdk_wallet::ChangeSet>,
    /// Active account index.
    pub(crate) account_index: u32,
    /// Whether the wallet has signing capabilities.
    pub(crate) mode: ProfileMode,
    /// Active scan policy for address discovery.
    pub(crate) scan_policy: ScanPolicy,
    /// Set by shells for profiles whose wallets only ever use child zero of
    /// each branch. Full scans then cover receive/change zero plus revealed
    /// children instead of walking the unused gap; explicit rescans do not.
    pub(crate) primary_address_scope: bool,
    // Ordinal Shield State (In-Memory Only)
    /// Outpoints currently marked as inscribed/protected.
    pub(crate) inscribed_utxos: std::collections::HashSet<bitcoin::OutPoint>,
    /// Verified non-common sat summaries keyed by protected outpoint.
    pub(crate) rare_sat_outpoints:
        std::collections::HashMap<bitcoin::OutPoint, crate::ordinals::client::RareSatSummary>,
    /// Cached inscription metadata known to the wallet.
    pub(crate) inscriptions: Vec<crate::ordinals::types::Inscription>,
    /// Cached read-only rune balances known to the wallet.
    pub(crate) rune_balances: Vec<crate::ordinals::types::RuneBalance>,
    /// Per-outpoint rune holdings verified at last ord sync
    /// (rune id `"block:tx"` -> raw amount in base units).
    pub(crate) outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
    /// Rune metadata cache keyed by rune ID.
    pub(crate) rune_info_cache: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
    /// Whether ordinals protection state is currently verified.
    pub(crate) ordinals_verified: bool,
    /// Whether inscription metadata refresh has completed.
    pub(crate) ordinals_metadata_complete: bool,
    /// Monotonic generation of the BDK chain/UTXO state.
    pub(crate) chain_state_generation: u64,
    /// Monotonic hint for hosts that publish balance/history/owned-output data.
    /// This is transport/cache metadata only, never signing authority.
    pub(crate) wallet_data_generation: u64,
    /// Monotonic hint for hosts that publish Ordinals/rune/classification data.
    /// This is transport/cache metadata only, never signing authority.
    pub(crate) asset_data_generation: u64,
    /// Wall-clock receipt time of the last successfully applied chain update.
    pub(crate) chain_observed_at_unix: Option<u64>,
    /// Chain generation for which the current asset classification was produced.
    pub(crate) ordinals_verified_generation: Option<u64>,
    /// Wall-clock receipt time of the matching verified Ordinals update.
    pub(crate) ordinals_observed_at_unix: Option<u64>,
    /// Wallet outpoints explicitly covered by the verified Ord response.
    pub(crate) classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
    pub(crate) cancellation_input_assets: Option<crate::cancellation::VerifiedCancellationInputs>,
    pub(crate) cancellation_target: Option<crate::cancellation::CancellationTargetCache>,
    /// Cryptographic identity of this wallet (Seed or Hardware).
    pub(crate) kind: WalletKind,
    /// Public derivation metadata used to create short-lived BDK signers for seed wallets.
    /// No private descriptor or signer container is retained here.
    pub(crate) signing_layout: Option<crate::layout::LayoutSpec>,
    /// Guard flag used to prevent overlapping sync operations.
    #[allow(dead_code)]
    pub(crate) is_syncing: bool,
    /// Timestamp (ms) when the sync latch was last acquired. Used to detect a latch held by an
    /// abandoned sync future (e.g. a hung network fetch whose JS caller gave up) so it cannot
    /// wedge syncing forever. The latch is advisory dedup only — state safety comes from
    /// `account_generation` checks plus `RefCell` serialization, not from this flag.
    #[allow(dead_code)]
    pub(crate) sync_latch_started_at_ms: f64,
    /// Monotonic generation used to invalidate stale async operations.
    pub(crate) account_generation: u64,
    /// When set, the next `prepare_requests` returns a Full (gap-limit) scan instead of an
    /// incremental sync, then clears itself. Used for an explicit "rescan" to discover funds on
    /// addresses past the currently-revealed frontier (e.g. a Sparrow user who keeps generating
    /// new receive addresses). In-memory only — not persisted.
    pub(crate) force_next_full: bool,
}

/// Describes how chain data should be fetched for a keychain set.
pub enum SyncRequestType {
    /// Full scan request.
    Full(FullScanRequest<KeychainKind>),
    /// Incremental sync request.
    Incremental(SyncRequest<(KeychainKind, u32)>),
}

/// Bundled sync request for taproot and optional payment wallets.
pub struct ZincSyncRequest {
    /// Taproot sync request.
    pub taproot: SyncRequestType,
    /// Optional payment sync request.
    pub payment: Option<SyncRequestType>,
    /// Descriptor-bound scripts already observed with activity. These only
    /// avoid repeat history-count reads; current UTXOs are always read afresh.
    pub active_scripts: std::collections::BTreeSet<bitcoin::ScriptBuf>,
}

/// User-facing balance view that separates total, spendable, and inscribed value.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ZincBalance {
    /// Raw combined wallet balance.
    pub total: bdk_wallet::Balance,
    /// Spendable balance after protection filtering.
    pub spendable: bdk_wallet::Balance,
    /// Display-focused spendable balance (payment wallet in dual mode).
    pub display_spendable: bdk_wallet::Balance,
    /// Estimated value currently marked as inscribed/protected.
    pub inscribed: u64,
}

/// Minimum sats kept with an inscription when estimating salvageable cardinal value.
const MIN_SALVAGE_PADDING_SATS: u64 = 546;
/// Age after which a held sync latch is considered abandoned and may be taken over.
/// JS callers give up on sync futures after 60s (BDK) / 30s (ordinals); anything holding
/// the latch past this is a hung fetch, not a live sync.
#[allow(dead_code)]
pub(crate) const SYNC_LATCH_STALE_MS: f64 = 120_000.0;
const DEFAULT_DAPP_ADDRESS_SCAN_DEPTH: u32 = 20;
const DAPP_SIGN_ADDRESS_SEARCH_DEPTH: u32 = 1000;

/// A single wallet UTXO with ordinal-awareness, for coin-control UIs (camelCase over WASM).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UtxoItem {
    /// Transaction id (hex).
    pub txid: String,
    /// Output index.
    pub vout: u32,
    /// Output value in sats.
    pub value_sats: u64,
    /// Derived address holding this UTXO, if it could be resolved.
    pub address: Option<String>,
    /// Keychain: `"external"` (receive) or `"internal"` (change).
    pub keychain: String,
    /// Owning wallet: `"taproot"` (vault) or `"payment"` (dual-scheme segwit branch).
    pub wallet_role: String,
    /// Whether the UTXO is confirmed.
    pub confirmed: bool,
    /// Confirmation count (0 when unconfirmed).
    pub confirmations: u32,
    /// True if the outpoint is protected (holds an inscription or rune).
    pub is_inscribed: bool,
    /// True if at least one known inscription sits in this UTXO.
    pub has_inscription: bool,
    /// True if the last verified ord sync found a non-common sat in this UTXO.
    #[serde(default)]
    pub has_rare_sats: bool,
    /// Number of non-common sats protected in this UTXO.
    #[serde(default)]
    pub rare_sat_count: u64,
    /// Highest Ordinal rarity present, when `hasRareSats` is true.
    #[serde(default)]
    pub highest_rarity: Option<String>,
    /// Exact non-common sat positions within this output.
    #[serde(default)]
    pub rare_sats: Vec<crate::ordinals::client::RareSatLocation>,
    /// Ids of inscriptions located in this UTXO.
    pub inscription_ids: Vec<String>,
    /// Byte offsets of those inscriptions within the UTXO.
    pub inscription_offsets: Vec<u64>,
    /// Conservative estimate of cardinal sats recoverable via salvage (0 unless inscription-bearing).
    pub cardinal_salvageable_sats: u64,
    /// Rune amounts known to sit in this UTXO (from the last verified ord sync).
    #[serde(default)]
    pub runes: Vec<crate::ordinals::runes::RuneAmount>,
}

/// Address-level dApp connect candidate with core-owned role eligibility.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappAddressCandidate {
    /// Derived address shown to the user.
    pub address: String,
    /// Public key for the derived address, when available.
    pub public_key: Option<String>,
    /// Provider address type (`p2tr`, `p2wpkh`, `p2sh`, or `p2pkh`).
    pub address_type: String,
    /// Owning wallet role (`taproot` or `payment`).
    pub wallet_role: String,
    /// Keychain for this selectable address (`external` receive or `internal` change).
    pub keychain: String,
    /// Absolute derivation index within the active logical account and keychain.
    pub derivation_index: u32,
    /// Clean, non-protected BTC currently held by this address.
    pub clean_btc_sats: u64,
    /// Confirmed subset of `clean_btc_sats`, useful for default selection.
    pub clean_confirmed_btc_sats: u64,
    /// Count of protected assets/UTXOs known on this address.
    pub protected_asset_count: u32,
    /// Known inscription ids on this address.
    pub inscription_ids: Vec<String>,
    /// True only when ordinals protection and metadata have both completed.
    pub classification_complete: bool,
    /// True when this address may be exposed as the payment/BTC dApp address.
    pub eligible_payment: bool,
    /// True when this address may be exposed as the ordinals/collectibles dApp address.
    pub eligible_ordinals: bool,
    /// User-facing reason this address cannot be selected as payment.
    pub payment_disabled_reason: Option<String>,
    /// User-facing reason this address cannot be selected as ordinals.
    pub ordinals_disabled_reason: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct OwnedAddressMatch {
    purpose: u32,
    keychain: KeychainKind,
    absolute_index: u32,
}

/// Account summary returned by discovery and account listing APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Account index.
    pub index: u32,
    /// Human-readable account label.
    pub label: String,
    /// Taproot receive address.
    pub taproot_address: String,
    /// Taproot public key for account receive path.
    pub taproot_public_key: String,
    /// Payment receive address when in dual mode.
    pub payment_address: Option<String>,
    /// Payment public key when in dual mode.
    pub payment_public_key: Option<String>,
}

/// Derived descriptor/public-key material for one account discovery candidate.
#[derive(Debug, Clone)]
pub struct DiscoveryAccountPlan {
    /// Account index.
    pub index: u32,
    /// Taproot external descriptor template.
    pub taproot_descriptor: String,
    /// Taproot internal/change descriptor template.
    pub taproot_change_descriptor: String,
    /// Account taproot public key.
    pub taproot_public_key: String,
    /// Receive index used for taproot lookups in this logical account.
    pub taproot_receive_index: u32,
    /// Optional payment external descriptor template.
    pub payment_descriptor: Option<String>,
    /// Optional payment internal/change descriptor template.
    pub payment_change_descriptor: Option<String>,
    /// Optional payment public key.
    pub payment_public_key: Option<String>,
    /// Optional payment receive index used for lookups in this logical account.
    pub payment_receive_index: Option<u32>,
}

/// Precomputed account discovery context that avoids exposing raw keys externally.
#[derive(Debug)]
pub struct DiscoveryContext {
    /// Network for the descriptors in this context.
    pub network: Network,
    /// Address scheme for descriptors in this context.
    pub scheme: AddressScheme,
    /// Account derivation mode for descriptor/account mapping.
    pub derivation_mode: DerivationMode,
    /// Payment branch type for dual descriptors.
    pub payment_address_type: PaymentAddressType,
    /// Cryptographic identity used for derivation.
    pub kind: WalletKind,
    /// Account plans to evaluate.
    pub accounts: Vec<DiscoveryAccountPlan>,
    /// Guard flag used to prevent overlapping sync operations.
    pub is_syncing: bool,
    /// Monotonic generation used to invalidate stale async operations.
    pub account_generation: u64,
}

fn payment_descriptor_for_xpub(
    xpub: &bdk_wallet::bitcoin::bip32::Xpub,
    address_type: PaymentAddressType,
    chain: u32,
) -> String {
    match address_type {
        PaymentAddressType::NativeSegwit => format!("wpkh({xpub}/{chain}/*)"),
        PaymentAddressType::NestedSegwit => format!("sh(wpkh({xpub}/{chain}/*))"),
        PaymentAddressType::Legacy => format!("pkh({xpub}/{chain}/*)"),
    }
}

fn standard_signing_layout(
    scheme: AddressScheme,
    derivation_mode: DerivationMode,
    payment_type: PaymentAddressType,
) -> crate::layout::LayoutSpec {
    use crate::layout::{BranchSpec, LayoutSpec, ScriptKind};

    let payment = (scheme == AddressScheme::Dual).then(|| BranchSpec {
        purpose: payment_type.purpose(),
        script: match payment_type {
            PaymentAddressType::NativeSegwit => ScriptKind::Wpkh,
            PaymentAddressType::NestedSegwit => ScriptKind::ShWpkh,
            PaymentAddressType::Legacy => ScriptKind::Pkh,
        },
    });

    LayoutSpec {
        vault: BranchSpec {
            purpose: 86,
            script: ScriptKind::Tr,
        },
        payment,
        derivation_mode,
    }
}

fn parse_extended_public_key(xpub: &str) -> Result<bdk_wallet::bitcoin::bip32::Xpub, String> {
    use bdk_wallet::bitcoin::bip32::Xpub;

    if let Ok(parsed) = Xpub::from_str(xpub) {
        return Ok(parsed);
    }

    let mut data = bdk_wallet::bitcoin::base58::decode_check(xpub)
        .map_err(|e| format!("Invalid extended public key: {e}"))?;
    if data.len() != 78 {
        return Err(format!(
            "Invalid extended public key payload length: {} (expected 78)",
            data.len()
        ));
    }

    let version: [u8; 4] = [data[0], data[1], data[2], data[3]];
    let normalized_version = match version {
        // mainnet xpub/ypub/zpub/Ypub/Zpub variants
        [0x04, 0x88, 0xB2, 0x1E]
        | [0x04, 0x9D, 0x7C, 0xB2]
        | [0x04, 0xB2, 0x47, 0x46]
        | [0x02, 0x95, 0xB4, 0x3F]
        | [0x02, 0xAA, 0x7E, 0xD3] => [0x04, 0x88, 0xB2, 0x1E],
        // testnet/signet tpub/upub/vpub/Upub/Vpub variants
        [0x04, 0x35, 0x87, 0xCF]
        | [0x04, 0x4A, 0x52, 0x62]
        | [0x04, 0x5F, 0x1C, 0xF6]
        | [0x02, 0x42, 0x89, 0xEF]
        | [0x02, 0x57, 0x54, 0x83] => [0x04, 0x35, 0x87, 0xCF],
        _ => {
            return Err(
                "Unsupported extended public key prefix (expected xpub/ypub/zpub/tpub/upub/vpub)"
                    .to_string(),
            );
        }
    };

    data[0..4].copy_from_slice(&normalized_version);
    Xpub::decode(&data).map_err(|e| format!("Invalid extended public key: {e}"))
}

fn taproot_output_key_from_address(
    address: &Address,
) -> Result<bitcoin::secp256k1::XOnlyPublicKey, String> {
    if address.address_type() != Some(AddressType::P2tr) {
        return Err(
            "Address watch mode currently supports taproot (bc1p/tb1p/bcrt1p) addresses only"
                .to_string(),
        );
    }

    let witness_program = address
        .witness_program()
        .ok_or_else(|| "Taproot address missing witness program".to_string())?;
    let key_bytes = witness_program.program().as_bytes();
    if key_bytes.len() != 32 {
        return Err(format!(
            "Invalid taproot witness program length: {}",
            key_bytes.len()
        ));
    }

    bitcoin::secp256k1::XOnlyPublicKey::from_slice(key_bytes)
        .map_err(|e| format!("Invalid taproot output key: {e}"))
}

fn taproot_watch_descriptor(address: &Address) -> Result<String, String> {
    let output_key = taproot_output_key_from_address(address)?;
    Ok(format!("tr({output_key})"))
}

/// Builder for constructing a `ZincWallet` from identity, network, and options.
pub struct WalletBuilder {
    network: Network,
    kind: Option<WalletKind>,
    mode: ProfileMode,
    scheme: AddressScheme,
    derivation_mode: DerivationMode,
    payment_address_type: PaymentAddressType,
    persistence: Option<ZincPersistence>,
    account_index: u32,
    scan_policy: ScanPolicy,
    // Private → semver-free. Set via with_layout(); overrides the default
    // BIP-86/84 descriptor derivation for Seed wallets.
    custom_layout: Option<crate::layout::LayoutSpec>,
}

impl ZincWallet {
    /// Recompute one approved public account export directly from this unlocked seed wallet.
    ///
    /// No xpub, descriptor, path, script type, or verification address is accepted from
    /// the caller. Custom, legacy, nested-SegWit, hardware, and watch-only layouts fail closed.
    pub fn companion_public_account_export(
        &self,
        logical_account: u32,
    ) -> Result<CompanionPublicAccountExport, String> {
        const MAX_HARDENED_INDEX: u32 = 0x7fff_ffff;
        if logical_account > MAX_HARDENED_INDEX {
            return Err("Companion account index is out of range".to_string());
        }
        let WalletKind::Seed { master_xprv } = &self.kind else {
            return Err("Companion export requires an unlocked seed wallet".to_string());
        };
        let layout = self
            .signing_layout
            .ok_or_else(|| "Companion export requires a known seed layout".to_string())?;
        if layout.vault.purpose != 86 || layout.vault.script != crate::layout::ScriptKind::Tr {
            return Err("Companion export supports only BIP-86 taproot".to_string());
        }
        if layout.payment.is_some_and(|branch| {
            branch.purpose != 84 || branch.script != crate::layout::ScriptKind::Wpkh
        }) {
            return Err("Companion export supports only BIP-84 payments".to_string());
        }
        let network = self.vault_wallet.network();
        let coin_type = u32::from(network != Network::Bitcoin);
        let (derivation_account, fixed_index) = layout.account_and_index(logical_account);
        let descriptor = |purpose: u32,
                          script: crate::layout::ScriptKind,
                          chain: u32|
         -> Result<String, String> {
            use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};

            let suffix = match layout.derivation_mode {
                DerivationMode::Account => format!("{chain}/*"),
                DerivationMode::Index => format!("{chain}/{fixed_index}"),
            };
            let path = DerivationPath::from(vec![
                ChildNumber::from_hardened_idx(purpose)
                    .map_err(|_| "Companion purpose is out of range".to_string())?,
                ChildNumber::from_hardened_idx(coin_type)
                    .map_err(|_| "Companion coin type is out of range".to_string())?,
                ChildNumber::from_hardened_idx(derivation_account)
                    .map_err(|_| "Companion account is out of range".to_string())?,
            ]);
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let mut account_xpriv = master_xprv
                .derive_priv(&secp, &path)
                .map_err(|_| "Companion account derivation failed".to_string())?;
            let result = (|| {
                let account_xpub = Xpub::from_priv(&secp, &account_xpriv);
                let fingerprint = master_xprv.fingerprint(&secp);
                let key = format!(
                    "[{fingerprint}/{purpose}'/{coin_type}'/{derivation_account}']{account_xpub}/{suffix}"
                );
                let unchecked = match script {
                    crate::layout::ScriptKind::Tr => format!("tr({key})"),
                    crate::layout::ScriptKind::Wpkh => format!("wpkh({key})"),
                    _ => return Err("Unsupported Companion script type".to_string()),
                };
                Descriptor::<DescriptorPublicKey>::from_str(&unchecked)
                    .map_err(|_| "Companion public descriptor was rejected".to_string())
                    .map(|descriptor| descriptor.to_string())
            })();
            account_xpriv.private_key.non_secure_erase();
            result
        };
        let taproot_external = descriptor(86, crate::layout::ScriptKind::Tr, 0)?;
        let taproot_internal = descriptor(86, crate::layout::ScriptKind::Tr, 1)?;
        // Companion v1 always exports the BIP-84 payment pair alongside BIP-86,
        // even when the source profile currently presents a unified Taproot UI.
        // The descriptors are recomputed from the seed, never accepted from the layout.
        let payment_external = descriptor(84, crate::layout::ScriptKind::Wpkh, 0)?;
        let payment_internal = descriptor(84, crate::layout::ScriptKind::Wpkh, 1)?;
        let verify = |text: &str| -> Result<String, String> {
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(text)
                .map_err(|_| "Companion descriptor failed to parse".to_string())?;
            descriptor
                .at_derivation_index(0)
                .map_err(|_| "Companion descriptor derivation failed".to_string())?
                .derived_descriptor(&bitcoin::secp256k1::Secp256k1::verification_only())
                .map_err(|_| "Companion descriptor derivation failed".to_string())?
                .address(network)
                .map_err(|_| "Companion descriptor address failed".to_string())
                .map(|address| address.to_string())
        };
        let verification_addresses = vec![
            verify(&taproot_external)?,
            verify(&taproot_internal)?,
            verify(&payment_external)?,
            verify(&payment_internal)?,
        ];
        let secp = bitcoin::secp256k1::Secp256k1::new();
        Ok(CompanionPublicAccountExport {
            account_index: logical_account,
            master_fingerprint: master_xprv.fingerprint(&secp).to_bytes(),
            taproot_external_descriptor: taproot_external,
            taproot_internal_descriptor: taproot_internal,
            payment_external_descriptor: payment_external,
            payment_internal_descriptor: payment_internal,
            verification_addresses,
        })
    }

    /// Prove fresh phone-authoritative wallet facts for one exact routine PSBT.
    ///
    /// The caller supplies no prevout value, ownership path, asset state, or
    /// change classification. Those facts come only from this unlocked seed
    /// wallet's current BDK UTXO set and the verified Ordinals result for the
    /// same chain generation. The snapshot becomes unavailable after 120
    /// seconds, during sync, or whenever either state source is incomplete.
    pub fn companion_routine_wallet_snapshot(
        &self,
        logical_account: u32,
        psbt_bytes: &[u8],
    ) -> Result<CompanionRoutineWalletSnapshot, String> {
        const MAX_PSBT_BYTES: usize = 256 * 1024;
        if logical_account != self.account_index || logical_account >= crate::MAX_DISCOVERY_ACCOUNTS
        {
            return Err("Companion routine account does not match the active wallet".to_string());
        }
        if !matches!(&self.kind, WalletKind::Seed { .. }) || self.signing_layout.is_none() {
            return Err("Companion routine facts require an unlocked seed wallet".to_string());
        }
        if self.is_syncing || !self.asset_state_is_current() {
            return Err("Companion routine wallet facts are unavailable or stale".to_string());
        }
        let now_unix = wasm_now_secs();
        let chain_observed_at = self
            .chain_observed_at_unix
            .ok_or_else(|| "Companion chain facts have not been refreshed".to_string())?;
        let ordinals_observed_at = self
            .ordinals_observed_at_unix
            .ok_or_else(|| "Companion asset facts have not been refreshed".to_string())?;
        if chain_observed_at > now_unix
            || ordinals_observed_at > now_unix
            || now_unix.saturating_sub(chain_observed_at) > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
            || now_unix.saturating_sub(ordinals_observed_at)
                > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
        {
            return Err("Companion routine wallet facts are stale".to_string());
        }
        if psbt_bytes.is_empty() || psbt_bytes.len() > MAX_PSBT_BYTES {
            return Err("Companion routine PSBT is outside the accepted bound".to_string());
        }
        let psbt = Psbt::deserialize(psbt_bytes)
            .map_err(|_| "Companion routine PSBT could not be decoded".to_string())?;
        if psbt.serialize() != psbt_bytes {
            return Err("Companion routine PSBT is not canonical".to_string());
        }
        if psbt.unsigned_tx.input.is_empty()
            || psbt.unsigned_tx.input.len() > 256
            || psbt.unsigned_tx.output.is_empty()
            || psbt.unsigned_tx.output.len() > 64
        {
            return Err(
                "Companion routine transaction shape is outside the accepted bound".to_string(),
            );
        }
        let input_outpoints: std::collections::HashSet<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        if input_outpoints.len() != psbt.unsigned_tx.input.len()
            || input_outpoints.iter().any(bitcoin::OutPoint::is_null)
        {
            return Err("Companion routine transaction inputs are invalid".to_string());
        }

        let slot = |payment: bool, keychain: KeychainKind| match (payment, keychain) {
            (false, KeychainKind::External) => CompanionRoutineDescriptorSlot::TaprootExternal,
            (false, KeychainKind::Internal) => CompanionRoutineDescriptorSlot::TaprootInternal,
            (true, KeychainKind::External) => CompanionRoutineDescriptorSlot::PaymentExternal,
            (true, KeychainKind::Internal) => CompanionRoutineDescriptorSlot::PaymentInternal,
        };
        let companion_index = |child: u32| match self.derivation_mode {
            DerivationMode::Account => child,
            DerivationMode::Index => logical_account,
        };

        let mut available_inputs = std::collections::HashMap::new();
        for (wallet, payment) in std::iter::once((&self.vault_wallet, false))
            .chain(self.payment_wallet.as_ref().map(|wallet| (wallet, true)))
        {
            for unspent in self
                .current_unspent(wallet)
                .filter(|utxo| input_outpoints.contains(&utxo.outpoint))
            {
                let descriptor_slot = slot(payment, unspent.keychain);
                let expected_script_type = match descriptor_slot {
                    CompanionRoutineDescriptorSlot::TaprootExternal
                    | CompanionRoutineDescriptorSlot::TaprootInternal => {
                        unspent.txout.script_pubkey.is_p2tr()
                    }
                    CompanionRoutineDescriptorSlot::PaymentExternal
                    | CompanionRoutineDescriptorSlot::PaymentInternal => {
                        unspent.txout.script_pubkey.is_p2wpkh()
                    }
                };
                if !expected_script_type {
                    return Err("Companion routine input uses an unsupported script".to_string());
                }
                let fact = CompanionRoutineInputFact {
                    outpoint: unspent.outpoint,
                    txout: unspent.txout.clone(),
                    slot: descriptor_slot,
                    derivation_index: companion_index(unspent.derivation_index),
                };
                if available_inputs.insert(unspent.outpoint, fact).is_some() {
                    return Err("Companion routine input ownership is ambiguous".to_string());
                }
            }
        }

        let mut inputs = Vec::with_capacity(psbt.unsigned_tx.input.len());
        for input in &psbt.unsigned_tx.input {
            let outpoint = input.previous_output;
            if !self.classified_outpoints.contains(&outpoint)
                || self.inscribed_utxos.contains(&outpoint)
                || self.rare_sat_outpoints.contains_key(&outpoint)
                || self.outpoint_runes.contains_key(&outpoint)
            {
                return Err("Companion routine input is unclassified or asset-bearing".to_string());
            }
            inputs.push(available_inputs.remove(&outpoint).ok_or_else(|| {
                "Companion routine input is not currently unspent by this wallet".to_string()
            })?);
        }

        let mut change_outputs = Vec::new();
        for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
            for (wallet, payment) in std::iter::once((&self.vault_wallet, false))
                .chain(self.payment_wallet.as_ref().map(|wallet| (wallet, true)))
            {
                let Some((keychain, child)) =
                    wallet.derivation_of_spk(output.script_pubkey.clone())
                else {
                    continue;
                };
                if keychain == KeychainKind::Internal {
                    change_outputs.push(CompanionRoutineChangeFact {
                        vout: u32::try_from(index)
                            .map_err(|_| "Companion routine output index overflow".to_string())?,
                        slot: slot(payment, keychain),
                        derivation_index: companion_index(child),
                    });
                }
                break;
            }
        }

        let tip = self.vault_wallet.local_chain().tip();
        if tip.height() == 0 || tip.hash() == bitcoin::BlockHash::all_zeros() {
            return Err("Companion routine chain tip is unavailable".to_string());
        }
        let canonical_inscription_id = |value: &str| {
            let bytes = value.as_bytes();
            (66..=80).contains(&bytes.len())
                && bytes[..64]
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                && bytes[64] == b'i'
                && !bytes[65..].is_empty()
                && bytes[65..].iter().all(u8::is_ascii_digit)
                && (bytes.len() == 66 || bytes[65] != b'0')
        };
        let mut protected_preview_ids: Vec<String> = self
            .inscriptions
            .iter()
            .filter(|inscription| {
                self.inscribed_utxos
                    .contains(&inscription.satpoint.outpoint)
                    && canonical_inscription_id(&inscription.id)
            })
            .map(|inscription| inscription.id.clone())
            .collect();
        protected_preview_ids.sort();
        protected_preview_ids.dedup();
        protected_preview_ids.truncate(3);
        Ok(CompanionRoutineWalletSnapshot {
            observed_at_unix: chain_observed_at.min(ordinals_observed_at),
            tip_hash: tip.hash().to_byte_array(),
            chain_state_generation: self.chain_state_generation,
            inputs,
            change_outputs,
            protected_preview_ids,
        })
    }

    fn temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
    ) -> Result<(SignersContainer, SignersContainer), String> {
        let WalletKind::Seed { master_xprv } = &self.kind else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        let layout = self
            .signing_layout
            .ok_or_else(|| "Seed signing layout is unavailable".to_string())?;
        let (derivation_account, _) = layout.account_and_index(self.account_index);
        let coin_type = u32::from(wallet.network() != Network::Bitcoin);
        let account_path = Zeroizing::new(format!(
            "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
            branch.purpose
        ));
        let secp = wallet.secp_ctx();

        let build = |keychain: KeychainKind, chain: u32| -> Result<SignersContainer, String> {
            let secret_descriptor = Zeroizing::new(branch.script.descriptor_at(
                account_path.as_str(),
                chain,
                self.fixed_index(),
            ));
            let (public_descriptor, keymap) = secret_descriptor
                .as_str()
                .into_wallet_descriptor(secp, wallet.network().into())
                .map_err(|_| "Failed to prepare temporary wallet signer".to_string())?;
            if &public_descriptor != wallet.public_descriptor(keychain) {
                return Err("Temporary signer does not match the watch-only wallet".to_string());
            }
            Ok(SignersContainer::build(
                keymap,
                wallet.public_descriptor(keychain),
                secp,
            ))
        };

        Ok((
            build(KeychainKind::External, 0)?,
            build(KeychainKind::Internal, 1)?,
        ))
    }

    fn sign_with_temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
        psbt: &mut Psbt,
        options: bdk_wallet::SignOptions,
    ) -> Result<(), String> {
        let (external, internal) = self.temporary_signers(wallet, branch)?;
        wallet
            .sign_with_signers(psbt, &[&external, &internal], options)
            .map_err(|e| format!("Wallet signing failed: {e}"))?;
        Ok(())
    }

    pub(crate) fn sign_role_with_temporary_signers(
        &self,
        payment_role: bool,
        psbt: &mut Psbt,
        options: bdk_wallet::SignOptions,
    ) -> Result<(), String> {
        let (WalletKind::Seed { .. }, Some(layout)) = (&self.kind, self.signing_layout) else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        if payment_role {
            let wallet = self
                .payment_wallet
                .as_ref()
                .ok_or_else(|| "Payment wallet not initialized".to_string())?;
            let branch = layout.payment.ok_or_else(|| {
                "Payment wallet exists without matching signer metadata".to_string()
            })?;
            self.sign_with_temporary_signers(wallet, branch, psbt, options)
        } else {
            self.sign_with_temporary_signers(&self.vault_wallet, layout.vault, psbt, options)
        }
    }

    /// Remove every live software-signing capability from this wallet in place.
    ///
    /// This is used by lock boundaries that may have outstanding read-only sync futures holding
    /// the wallet allocation alive. Persistent BDK wallets are watch-only, and clearing their
    /// keymaps is defense in depth; erasing and replacing the identity makes every direct
    /// private-key derivation and temporary-signer path fail closed.
    pub fn lock_private_material(&mut self) {
        let watched_address = self.peek_taproot_address(0);

        if let WalletKind::Seed { master_xprv } = &mut self.kind {
            master_xprv.private_key.non_secure_erase();
        }

        // bdk_wallet 3.2 deprecates wallet-held keymaps but still stores them;
        // keep clearing them while the API exists. Signing never reads them:
        // it uses temporary signer containers (`sign_with_temporary_signers`).
        #[allow(deprecated)]
        {
            self.vault_wallet
                .set_keymap(KeychainKind::External, Default::default());
            self.vault_wallet
                .set_keymap(KeychainKind::Internal, Default::default());
            if let Some(payment_wallet) = &mut self.payment_wallet {
                payment_wallet.set_keymap(KeychainKind::External, Default::default());
                payment_wallet.set_keymap(KeychainKind::Internal, Default::default());
            }
        }

        self.kind = WalletKind::WatchAddress(watched_address);
        self.account_generation = self.account_generation.wrapping_add(1);
        self.is_syncing = false;
        self.sync_latch_started_at_ms = 0.0;
    }

    fn watched_address(&self) -> Option<&Address> {
        match &self.kind {
            WalletKind::WatchAddress(address) => Some(address),
            _ => None,
        }
    }

    pub fn derive_public_key_internal(
        &self,
        purpose: u32,
        _network: Network,
        account: u32,
        index: u32,
    ) -> Result<String, String> {
        self.derive_public_key_for_chain_internal(purpose, account, 0, index)
    }

    fn derive_public_key_for_chain_internal(
        &self,
        purpose: u32,
        account: u32,
        chain: u32,
        index: u32,
    ) -> Result<String, String> {
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();

        match &self.kind {
            WalletKind::Seed { master_xprv } => {
                let network = self.vault_wallet.network();
                let coin_type = u32::from(network != Network::Bitcoin);

                let derivation_path = [
                    // SECURITY: return an error instead of panicking if a derivation index
                    // exceeds the BIP-32 hardened/normal bound (2^31). A dynamic/untrusted
                    // index would otherwise abort the WASM runtime (DoS).
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(purpose)
                        .map_err(|e| format!("Invalid purpose index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(coin_type)
                        .map_err(|e| format!("Invalid coin_type index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(account)
                        .map_err(|e| format!("Invalid account index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_normal_idx(chain)
                        .map_err(|e| format!("Invalid chain index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_normal_idx(index)
                        .map_err(|e| format!("Invalid index: {e}"))?,
                ];

                let child_xprv = master_xprv
                    .derive_priv(&secp, &derivation_path)
                    .map_err(|e| format!("Key derivation failed: {e}"))?;

                let public_key = child_xprv.private_key.public_key(&secp);

                // Check purpose to decide format
                if purpose == 86 {
                    // Taproot (BIP-86) uses 32-byte x-only public keys
                    let (x_only, _parity) = public_key.x_only_public_key();
                    Ok(x_only.to_string())
                } else {
                    // SegWit (BIP-84) uses 33-byte compressed public keys
                    Ok(public_key.to_string())
                }
            }
            WalletKind::Hardware {
                taproot_external,
                payment_external,
                ..
            } => {
                // For hardware wallets, we derive from the provided public descriptors.
                // Desc format is usually like: tr([fp/path]xpub.../0/*)
                let desc_str = if purpose == 86 {
                    taproot_external
                } else {
                    payment_external.as_ref().ok_or_else(|| {
                        "Payment descriptor missing for this hardware wallet".to_string()
                    })?
                };

                // 1. Extract the Xpub string from the descriptor.
                // Find either the character after ']' or the first '(' which starts the descriptor payload.
                let xpub_start_part = if let Some(pos) = desc_str.find(']') {
                    &desc_str[pos + 1..]
                } else if let Some(pos) = desc_str.find('(') {
                    &desc_str[pos + 1..]
                } else {
                    desc_str
                };

                // Find the first slash indicating the derivation path start from the xpub.
                // If no slash, use the whole string (it might be a plain xpub or have trailing descriptor syntax).
                let xpub_end_pos = xpub_start_part.find('/').unwrap_or(xpub_start_part.len());
                let xpub_str = xpub_start_part[..xpub_end_pos].trim_end_matches(')');

                // 2. Parse and derive.
                use bitcoin::bip32::{ChildNumber, Xpub};
                use std::str::FromStr;
                let xpub = Xpub::from_str(xpub_str).map_err(|e| {
                    format!("Failed to parse xpub from descriptor (part: {xpub_str}): {e}")
                })?;

                // Derive /0/index (assuming external chain '0' matches our descriptors)
                let derived_xpub = xpub
                    .derive_pub(
                        &secp,
                        &[
                            ChildNumber::from_normal_idx(0)
                                .map_err(|e| format!("Invalid chain index: {e}"))?,
                            // SECURITY: avoid panic on out-of-range derivation index.
                            ChildNumber::from_normal_idx(index)
                                .map_err(|e| format!("Invalid index: {e}"))?,
                        ],
                    )
                    .map_err(|e| format!("Failed to derive public key from xpub: {e}"))?;

                let public_key = derived_xpub.public_key;

                if purpose == 86 {
                    let (x_only, _parity) = public_key.x_only_public_key();
                    Ok(x_only.to_string())
                } else {
                    Ok(public_key.to_string())
                }
            }
            WalletKind::WatchAddress(address) => {
                if purpose != 86 {
                    return Err(ZincError::CapabilityMissing.to_string());
                }
                let output_key = taproot_output_key_from_address(address)
                    .map_err(|_| ZincError::CapabilityMissing.to_string())?;
                Ok(output_key.to_string())
            }
        }
    }

    /// Return the cached inscriptions currently tracked by the wallet.
    #[must_use]
    pub fn inscriptions(&self) -> &[crate::ordinals::types::Inscription] {
        &self.inscriptions
    }

    /// Look up cached rune metadata by canonical ID or (spaced) name.
    #[must_use]
    pub fn rune_info(&self, id_or_name: &str) -> Option<crate::ordinals::types::RuneInfo> {
        if let Some(info) = self.rune_info_cache.get(id_or_name) {
            return Some(info.clone());
        }
        self.rune_info_cache
            .values()
            .find(|info| info.spaced_rune == id_or_name)
            .cloned()
    }

    /// Insert resolved rune metadata into the cache.
    pub fn cache_rune_infos(
        &mut self,
        infos: impl IntoIterator<Item = crate::ordinals::types::RuneInfo>,
    ) {
        for info in infos {
            self.rune_info_cache.insert(info.id.clone(), info);
        }
    }

    /// Return the cached rune balances currently tracked by the wallet.
    #[must_use]
    pub fn rune_balances(&self) -> &[crate::ordinals::types::RuneBalance] {
        &self.rune_balances
    }

    /// Join immutable icon metadata onto the display holdings without another
    /// backend read. Dynamic rune facts are still fetched by every Ord scan.
    #[must_use]
    pub fn rune_balances_for_display(&self) -> Vec<crate::ordinals::types::RuneBalanceDisplay> {
        self.rune_balances
            .iter()
            .map(|balance| {
                let info = match &balance.id {
                    Some(id) => self.rune_info_cache.get(id),
                    None => self.rune_info_cache.values().find(|info| {
                        info.spaced_rune
                            .chars()
                            .filter(|c| *c != '•')
                            .eq(balance.rune.chars().filter(|c| *c != '•'))
                    }),
                };
                crate::ordinals::types::RuneBalanceDisplay {
                    balance: balance.clone(),
                    parent: info.map(|info| info.parent.clone()),
                    parent_resolved: info.map(|_| true),
                }
            })
            .collect()
    }

    /// Return the current account generation counter.
    #[must_use]
    pub fn account_generation(&self) -> u64 {
        self.account_generation
    }

    /// Return the currently active account index.
    #[must_use]
    pub fn active_account_index(&self) -> u32 {
        self.account_index
    }

    /// Return the Bitcoin network bound to this wallet instance.
    #[must_use]
    pub fn network(&self) -> Network {
        self.vault_wallet.network()
    }

    /// Return whether a sync operation is currently in progress.
    #[must_use]
    pub fn is_syncing(&self) -> bool {
        self.is_syncing
    }

    /// Try to acquire the sync latch. Returns `false` when another sync is genuinely in
    /// progress. A latch older than [`SYNC_LATCH_STALE_MS`] is treated as abandoned (its
    /// future was dropped by the caller or is stuck on a dead connection) and taken over,
    /// so a single hung sync cannot permanently block all future syncs.
    #[allow(dead_code)]
    pub(crate) fn try_begin_sync(&mut self, now_ms: f64) -> bool {
        if self.is_syncing {
            let held_for_ms = now_ms - self.sync_latch_started_at_ms;
            if held_for_ms < SYNC_LATCH_STALE_MS {
                return false;
            }
            zinc_log_info!(
                target: LOG_TARGET_BUILDER,
                "sync latch held for {:.0}ms; assuming abandoned sync and taking over",
                held_for_ms
            );
        }
        self.is_syncing = true;
        self.sync_latch_started_at_ms = now_ms;
        true
    }

    /// Return whether ordinals protection data is verified.
    #[must_use]
    pub fn ordinals_verified(&self) -> bool {
        self.ordinals_verified
    }

    /// Return whether ordinals metadata refresh completed successfully.
    #[must_use]
    pub fn ordinals_metadata_complete(&self) -> bool {
        self.ordinals_metadata_complete
    }

    /// Return the generation callers must bind to an asynchronous asset resolve.
    #[must_use]
    pub fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    /// Return the material public wallet-data generation for host publication.
    ///
    /// This generation is a cache/transport hint. Transaction construction and
    /// signing must continue to use the account/chain generations and native
    /// snapshot revalidation APIs.
    #[must_use]
    pub fn wallet_data_generation(&self) -> u64 {
        self.wallet_data_generation
    }

    /// Return the material public asset-data generation for host publication.
    ///
    /// This generation is a cache/transport hint. It does not prove that asset
    /// state is current; callers must still check the native verification APIs.
    #[must_use]
    pub fn asset_data_generation(&self) -> u64 {
        self.asset_data_generation
    }

    pub(crate) fn asset_state_is_current(&self) -> bool {
        self.ordinals_verified
            && self.ordinals_metadata_complete
            && self.ordinals_verified_generation == Some(self.chain_state_generation)
    }

    pub(crate) fn invalidate_asset_state(&mut self) {
        self.cancellation_input_assets = None;
        let changed = self.ordinals_verified
            || self.ordinals_metadata_complete
            || self.ordinals_verified_generation.is_some()
            || self.ordinals_observed_at_unix.is_some()
            || !self.classified_outpoints.is_empty();
        self.ordinals_verified = false;
        self.ordinals_metadata_complete = false;
        self.ordinals_verified_generation = None;
        self.ordinals_observed_at_unix = None;
        self.classified_outpoints.clear();
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_current_wallet_outpoints_classified_for_test(&mut self) {
        let changed = !self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation != Some(self.chain_state_generation);
        self.classified_outpoints = self
            .collect_utxo_outpoints()
            .into_iter()
            .filter_map(|(outpoint, _)| outpoint.parse().ok())
            .collect();
        self.ordinals_verified = true;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = Some(self.chain_state_generation);
        self.ordinals_observed_at_unix = Some(wasm_now_secs());
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
    }

    /// Height of the wallet's local chain tip. Lets hosts that orchestrate
    /// ordinals syncs outside the wallet lock run the same indexer-lag check
    /// as [`Self::sync_ordinals_protection`].
    #[must_use]
    pub fn chain_tip_height(&self) -> u32 {
        self.vault_wallet.local_chain().tip().height()
    }

    /// Fail-closed marker: drop ordinals protection verification. For hosts
    /// that detect a lagging ord indexer during a lock-free ordinals refresh —
    /// mirrors what the in-wallet sync methods do on that error path.
    pub fn mark_ordinals_unverified(&mut self) {
        self.invalidate_asset_state();
    }

    /// Return `true` when the wallet uses unified addressing.
    pub fn is_unified(&self) -> bool {
        self.scheme == AddressScheme::Unified
    }

    /// Return the active derivation mode.
    #[must_use]
    pub fn derivation_mode(&self) -> DerivationMode {
        self.derivation_mode
    }

    /// Return the profile mode (`seed` vs `watch`).
    #[must_use]
    pub fn profile_mode(&self) -> ProfileMode {
        self.mode
    }

    /// Return the active payment address type.
    #[must_use]
    pub fn payment_address_type(&self) -> PaymentAddressType {
        self.payment_address_type
    }

    fn logical_account_path(&self, logical_account_index: u32) -> (u32, u32) {
        match self.derivation_mode {
            DerivationMode::Account => (logical_account_index, 0),
            DerivationMode::Index => (0, logical_account_index),
        }
    }

    fn active_receive_index(&self) -> u32 {
        self.logical_account_path(self.account_index).1
    }

    /// BDK numbers the only script in a fixed descriptor zero. BIP32 origins
    /// still carry the selected logical account index; never confuse the two.
    fn key_index(&self, descriptor_index: u32) -> u32 {
        match self.derivation_mode {
            DerivationMode::Account => descriptor_index,
            DerivationMode::Index => self.account_index,
        }
    }

    fn fixed_index(&self) -> Option<u32> {
        (self.derivation_mode == DerivationMode::Index).then_some(self.account_index)
    }

    pub(crate) fn active_derivation_account(&self) -> u32 {
        self.logical_account_path(self.account_index).0
    }

    fn dual_payment_purpose(&self) -> u32 {
        self.payment_address_type.purpose()
    }

    /// Reveal the selected receive paths for incremental sync. Account-mode
    /// profiles receive at child zero; index-mode descriptors already contain
    /// the selected child. In both cases BDK's primary script is index zero.
    pub(crate) fn ensure_primary_spks_revealed(&mut self) {
        let receive_index = 0;
        let _: Vec<_> = self
            .vault_wallet
            .reveal_addresses_to(KeychainKind::External, receive_index)
            .collect();
        if let Some(w) = &mut self.payment_wallet {
            let _: Vec<_> = w
                .reveal_addresses_to(KeychainKind::External, receive_index)
                .collect();
        }
    }

    /// Return `true` when wallet state indicates a full scan is needed.
    pub fn needs_full_scan(&self) -> bool {
        // If we have no transactions and the tip is at genesis (or missing), we likely need a full scan
        self.vault_wallet.local_chain().tip().height() == 0
    }

    /// Reveal and return the next taproot receive address.
    pub fn next_taproot_address(&mut self) -> Result<Address, String> {
        if let Some(address) = self.watched_address() {
            return Ok(address.clone());
        }

        if self.derivation_mode == DerivationMode::Index {
            return Ok(self.peek_taproot_address(0));
        }
        let info = self
            .vault_wallet
            .reveal_next_address(KeychainKind::External);
        Ok(info.address)
    }

    /// Return the next UNUSED taproot receive address (Sparrow-style): the lowest revealed address
    /// that has not received funds, revealing a fresh one only if every revealed address is used.
    /// Idempotent until the returned address is used. May reveal (mutating state) — persist after.
    pub fn next_unused_taproot_address(&mut self) -> Result<Address, String> {
        if let Some(address) = self.watched_address() {
            return Ok(address.clone());
        }
        if self.derivation_mode == DerivationMode::Index {
            return Ok(self.peek_taproot_address(0));
        }
        Ok(self
            .vault_wallet
            .next_unused_address(KeychainKind::External)
            .address)
    }

    /// Peek a taproot receive address at `index` without advancing state.
    pub fn peek_taproot_address(&self, index: u32) -> Address {
        if let Some(address) = self.watched_address() {
            let _ = index;
            return address.clone();
        }

        let resolved_index = if self.fixed_index().is_some() {
            0
        } else {
            index
        };
        self.vault_wallet
            .peek_address(KeychainKind::External, resolved_index)
            .address
    }

    /// Reveal and return the next payment address in dual mode.
    ///
    /// In unified mode this returns the next taproot address.
    pub fn get_payment_address(&mut self) -> Result<bitcoin::Address, String> {
        if self.scheme == AddressScheme::Dual {
            if self.derivation_mode == DerivationMode::Index {
                return self
                    .peek_payment_address(0)
                    .ok_or_else(|| "Payment wallet not initialized".to_string());
            }
            if let Some(wallet) = &mut self.payment_wallet {
                Ok(wallet.reveal_next_address(KeychainKind::External).address)
            } else {
                Err("Payment wallet not initialized".to_string())
            }
        } else {
            self.next_taproot_address()
        }
    }

    /// Peek a payment receive address at `index`.
    ///
    /// In unified mode this resolves to the taproot branch.
    pub fn peek_payment_address(&self, index: u32) -> Option<Address> {
        if self.scheme == AddressScheme::Dual {
            let resolved_index = if self.fixed_index().is_some() {
                0
            } else {
                index
            };
            self.payment_wallet.as_ref().map(|w| {
                w.peek_address(KeychainKind::External, resolved_index)
                    .address
            })
        } else {
            Some(self.peek_taproot_address(index))
        }
    }

    /// Export a persistence snapshot containing merged loaded+staged changesets.
    pub fn export_changeset(&self) -> Result<ZincPersistence, String> {
        // 1. Vault: Start with loaded changeset, merge staged changes
        let mut vault_changeset = self.loaded_vault_changeset.clone();
        if let Some(staged) = self.vault_wallet.staged() {
            vault_changeset.merge(staged.clone());
        }

        // Ensure network and genesis are set (safety net for fresh wallets/empty state)
        let network = self.vault_wallet.network();
        vault_changeset.network = Some(network);

        // Ensure descriptors are set
        vault_changeset.descriptor = Some(
            self.vault_wallet
                .public_descriptor(KeychainKind::External)
                .clone(),
        );
        vault_changeset.change_descriptor = Some(
            self.vault_wallet
                .public_descriptor(KeychainKind::Internal)
                .clone(),
        );

        let genesis_hash = bitcoin::blockdata::constants::genesis_block(network)
            .header
            .block_hash();
        // Check if genesis is missing directly
        vault_changeset
            .local_chain
            .blocks
            .entry(0)
            .or_insert(Some(genesis_hash));

        // 2. Payment: Start with loaded changeset, merge staged changes
        let mut payment_changeset = self.loaded_payment_changeset.clone();

        if let Some(w) = &self.payment_wallet {
            // Ensure we have a base changeset to work with if we initialized one
            let mut pcs = payment_changeset.take().unwrap_or_default();

            if let Some(staged) = w.staged() {
                pcs.merge(staged.clone());
            }

            let net = w.network();
            pcs.network = Some(net);

            // Ensure descriptors are set for payment wallet
            pcs.descriptor = Some(w.public_descriptor(KeychainKind::External).clone());
            pcs.change_descriptor = Some(w.public_descriptor(KeychainKind::Internal).clone());

            let gen_hash = bitcoin::blockdata::constants::genesis_block(net)
                .header
                .block_hash();
            pcs.local_chain.blocks.entry(0).or_insert(Some(gen_hash));
            // Assign back to option
            payment_changeset = Some(pcs);
        } else {
            // If no payment wallet, ensure we don't persist stale data
            payment_changeset = None;
        }

        Ok(ZincPersistence {
            current_state: self.current_state.clone(),
            taproot: Some(vault_changeset),
            payment: payment_changeset,
        })
    }

    /// Check whether the configured Esplora endpoint is reachable.
    pub async fn check_connection(esplora_url: &str) -> bool {
        let client = configured_esplora_client(esplora_url);

        match client {
            Ok(c) => c.get_height().await.is_ok(),
            Err(_) => false,
        }
    }

    /// Build sync requests for taproot/payment wallets.
    pub fn prepare_requests(&self, force_full: bool) -> ZincSyncRequest {
        let now = wasm_now_secs();
        // Full (gap-limit) scan only when we must: the first-ever sync (no chain tip yet) or an
        // explicit rescan. Otherwise an incremental sync over already-revealed spks — far fewer
        // requests, so routine syncs and the post-unlock refresh land quickly. Newly-revealed
        // receive addresses are included automatically (they're part of the revealed set); funds on
        // addresses past the revealed frontier are picked up by a forced rescan.
        let full = force_full || self.needs_full_scan();
        let policy = self.scan_policy;
        // Index-mode descriptors already have exactly one child per branch.
        let primary_only =
            full && !force_full && self.primary_address_scope && self.fixed_index().is_none();

        let build = |w: &Wallet| -> SyncRequestType {
            if primary_only {
                SyncRequestType::Full(Self::primary_scope_full_scan_request(w, now))
            } else if full {
                SyncRequestType::Full(Self::flexible_full_scan_request(w, policy, now))
            } else {
                SyncRequestType::Incremental(Self::flexible_sync_request(w, now))
            }
        };

        let vault = build(&self.vault_wallet);
        let payment = self.payment_wallet.as_ref().map(build);

        ZincSyncRequest {
            taproot: vault,
            payment,
            active_scripts: self
                .current_state
                .as_ref()
                .map(|state| state.active_scripts().clone())
                .unwrap_or_default(),
        }
    }

    /// Restrict initial full scans to child zero of each branch plus revealed
    /// children. Only for profiles that never rotate addresses: Zinc-created
    /// seeds and named single-address providers. Explicit rescans stay full.
    pub fn set_primary_address_scope(&mut self, enabled: bool) {
        if self.primary_address_scope != enabled {
            self.idle_refresh.clear();
        }
        self.primary_address_scope = enabled;
    }

    /// Request that the next `prepare_requests` performs a full gap-limit scan (it then reverts to
    /// incremental). Use for an explicit "rescan" to discover funds beyond the revealed frontier.
    pub fn request_full_rescan(&mut self) {
        self.idle_refresh.clear();
        self.force_next_full = true;
    }

    /// Retire every in-flight read generation without changing wallet identity
    /// or descriptors. Legacy WASM fetches cannot always be physically aborted;
    /// their apply step observes this generation change and fails stale instead.
    pub fn retire_inflight_sync(&mut self) {
        self.account_generation = self.account_generation.wrapping_add(1);
        self.is_syncing = false;
        self.sync_latch_started_at_ms = 0.0;
    }

    /// Apply taproot/payment updates and return merged event strings.
    pub fn apply_sync(
        &mut self,
        vault_update: impl Into<bdk_wallet::Update>,
        payment_update: Option<impl Into<bdk_wallet::Update>>,
    ) -> Result<Vec<String>, String> {
        let vault_update = vault_update.into();
        let payment_update = payment_update.map(Into::into);

        if self.payment_wallet.is_some() && payment_update.is_none() {
            // An incomplete dual-wallet sync cannot establish a coherent spend
            // view. Retire the previous verified snapshot even though no update
            // is applied.
            self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
            self.chain_observed_at_unix = None;
            self.invalidate_asset_state();
            return Err("Payment wallet update is required for a coherent sync".to_string());
        }

        // A construction snapshot only becomes stale when the best-chain tip or an
        // owned output actually changes. Esplora may return a valid but identical
        // update on every poll; treating that as a new generation needlessly retires
        // verified Ordinals state and every transaction prepared from it.
        let construction_state = |wallet: &Wallet| {
            let tip = wallet.latest_checkpoint().block_id();
            let mut outputs: Vec<_> = wallet.list_unspent().collect();
            outputs.sort_by_key(|output| output.outpoint);
            (tip, outputs)
        };
        let vault_before = construction_state(&self.vault_wallet);
        let payment_before = self.payment_wallet.as_ref().map(&construction_state);
        let balance_before = self.get_raw_balance();
        let history_before = self.get_transaction_page(20, None).ok();

        // `Wallet::apply_update` can only fail while connecting its chain update;
        // preflight both chains on clones before mutating either wallet. This makes
        // the two-keychain apply boundary atomic without cloning signer state.
        let preflight = |wallet: &Wallet, update: &bdk_wallet::Update| -> Result<(), String> {
            if let Some(chain_update) = update.chain.clone() {
                wallet
                    .local_chain()
                    .clone()
                    .apply_update(chain_update)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        };
        preflight(&self.vault_wallet, &vault_update)?;
        if let (Some(wallet), Some(update)) = (&self.payment_wallet, &payment_update) {
            preflight(wallet, update)?;
        }

        let mut all_events = Vec::new();

        // 1. Apply Vault Update
        let vault_events = match self.vault_wallet.apply_update_events(vault_update) {
            Ok(events) => events,
            Err(error) => {
                self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
                self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
                self.chain_observed_at_unix = None;
                self.invalidate_asset_state();
                return Err(error.to_string());
            }
        };

        for event in vault_events {
            all_events.push(format!("taproot:{event:?}"));
        }

        // 2. Apply Payment Update
        match (&mut self.payment_wallet, payment_update) {
            (Some(w), Some(u)) => {
                let payment_events = match w.apply_update_events(u) {
                    Ok(events) => events,
                    Err(error) => {
                        self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
                        self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
                        self.chain_observed_at_unix = None;
                        self.invalidate_asset_state();
                        return Err(error.to_string());
                    }
                };
                for event in payment_events {
                    all_events.push(format!("payment:{event:?}"));
                }
            }
            (Some(_), None) => unreachable!("coherent payment update checked before mutation"),
            (None, _) => {}
        }

        let vault_after = construction_state(&self.vault_wallet);
        let payment_after = self.payment_wallet.as_ref().map(construction_state);
        let balance_after = self.get_raw_balance();
        let history_after = self.get_transaction_page(20, None).ok();
        let vault_confirmation_view_changed = vault_before.0 != vault_after.0
            && (!vault_before.1.is_empty() || !vault_after.1.is_empty());
        let payment_confirmation_view_changed = match (&payment_before, &payment_after) {
            (Some(before), Some(after)) => {
                before.0 != after.0 && (!before.1.is_empty() || !after.1.is_empty())
            }
            _ => false,
        };
        if vault_confirmation_view_changed
            || payment_confirmation_view_changed
            || vault_before.1 != vault_after.1
            || payment_before.as_ref().map(|state| &state.1)
                != payment_after.as_ref().map(|state| &state.1)
            || balance_before != balance_after
            || history_before != history_after
        {
            self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
        }
        if vault_before != vault_after || payment_before != payment_after {
            // Chain data and asset classifications form one coherent snapshot.
            // Only a material spend-state change retires that snapshot.
            self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
            self.invalidate_asset_state();
        }
        self.chain_observed_at_unix = Some(wasm_now_secs());

        Ok(all_events)
    }

    /// Rebuild wallet state from current public descriptors, clearing cached sync state.
    pub fn reset_sync_state(&mut self) -> Result<(), String> {
        self.current_state = None;
        self.activity_pager = None;
        self.activity_first_page = None;
        self.activity_pages.clear();
        self.activity_serial = self.activity_serial.wrapping_add(1);
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "resetting wallet sync state (chain mismatch recovery)"
        );

        // 1. Reset Vault Wallet
        let vault_desc = self
            .vault_wallet
            .public_descriptor(KeychainKind::External)
            .to_string();
        let network = self.vault_wallet.network();
        self.vault_wallet = if matches!(&self.kind, WalletKind::WatchAddress(_)) {
            Wallet::create_single(vault_desc)
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to reset taproot wallet: {e}"))?
        } else {
            let vault_change_desc = self
                .vault_wallet
                .public_descriptor(KeychainKind::Internal)
                .to_string();
            Wallet::create(vault_desc, vault_change_desc)
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to reset taproot wallet: {e}"))?
        };
        self.loaded_vault_changeset = bdk_wallet::ChangeSet::default();

        // 2. Reset Payment Wallet (if exists)
        if let Some(w) = &self.payment_wallet {
            let pay_desc = w.public_descriptor(KeychainKind::External).to_string();
            let pay_change_desc = w.public_descriptor(KeychainKind::Internal).to_string();

            self.payment_wallet = Some(
                Wallet::create(pay_desc, pay_change_desc)
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to reset payment wallet: {e}"))?,
            );
            self.loaded_payment_changeset = Some(bdk_wallet::ChangeSet::default());
        }

        // 3. Increment account generation to invalidate any in-flight syncs
        self.account_generation = self.account_generation.wrapping_add(1);
        self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
        self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
        self.chain_observed_at_unix = None;
        self.invalidate_asset_state();
        // In-flight syncs of the old generation bail on the generation check without clearing
        // the latch, so release it here or the new account could never sync.
        self.is_syncing = false;
        // The rebuilt wallets start with nothing revealed; restore the primary-receive
        // invariant so incremental syncs keep covering the selected receive index.
        self.ensure_primary_spks_revealed();

        Ok(())
    }

    /// Refresh current UTXOs against Esplora; Activity is fetched separately.
    pub async fn sync(&mut self, esplora_url: &str) -> Result<Vec<String>, String> {
        let client = configured_esplora_client(esplora_url).map_err(|error| {
            serialize_backend_failure(&BackendFailureV1::from_esplora(
                &error,
                BackendOperationV1::Connect,
            ))
        })?;

        let requests = self.prepare_requests(self.force_next_full);
        self.force_next_full = false;
        let stop_gap = self.scan_policy.account_gap_limit as usize;
        let parallel_requests = 5;

        // 1. Sync Vault
        let vault_update = crate::current_state::fetch_esplora(
            &client,
            requests.taproot,
            stop_gap,
            parallel_requests,
        )
        .await
        .map_err(|error| serialize_backend_failure(&error.backend_failure()))?;

        // 2. Sync Payment (if exists)
        let payment_update = if let Some(req) = requests.payment {
            Some(
                crate::current_state::fetch_esplora(&client, req, stop_gap, parallel_requests)
                    .await
                    .map_err(|error| serialize_backend_failure(&error.backend_failure()))?,
            )
        } else {
            None
        };

        self.apply_current_state(vault_update, payment_update)
    }

    /// Collect the wallet's main receive addresses for ordinals sync.
    ///
    /// Strict scan policy intentionally limits this to index `0` receive paths:
    /// taproot external/0 and (when dual) payment external/0.
    /// Collect the wallet's main receive addresses for ordinals sync.
    ///
    /// The scan policy determines how many addresses are checked:
    /// - `address_scan_depth`: Ensuring at least N addresses are scanned.
    /// - Discovered active addresses from incremental sync.
    pub fn collect_active_addresses(&self) -> Vec<String> {
        if let Some(address) = self.watched_address() {
            return vec![address.to_string()];
        }

        let mut addresses = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            // 1. Always include up to address_scan_depth
            for i in 0..self.scan_policy.address_scan_depth {
                let addr = wallet
                    .peek_address(KeychainKind::External, i)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }

            // 2. CRITICAL for ordinal safety: include every address that currently holds a UTXO
            // (these are USED addresses, which list_unused_addresses omits). Multi-address HD wallets
            // like Sparrow hold inscriptions across many used addresses; without this the ordinals scan
            // never sees them, inscribed_utxos stays empty for those outpoints, and a normal send would
            // happily select an inscription UTXO. Covers both external and internal keychains.
            for u in self.current_unspent(wallet) {
                let addr = wallet
                    .peek_address(u.keychain, u.derivation_index)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }

            // 3. Include revealed-but-unused addresses too (gap addresses), for completeness.
            for info in wallet.list_unused_addresses(KeychainKind::External) {
                let addr = info.address.to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        addresses
    }

    /// Addresses that currently hold a UTXO (across vault + payment keychains). Inscriptions and runes
    /// are UTXO-bound, so this is the complete, minimal set the ordinals sync needs — it skips the
    /// empty gap/unused addresses `collect_active_addresses` includes (each costs an ord round-trip
    /// but can never hold an asset). This is what makes "digital artifacts" populate quickly.
    pub fn collect_utxo_addresses(&self) -> Vec<String> {
        if let Some(address) = self.watched_address() {
            return vec![address.to_string()];
        }

        let mut addresses = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            for u in self.current_unspent(wallet) {
                let addr = wallet
                    .peek_address(u.keychain, u.derivation_index)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        addresses
    }

    /// All wallet outpoints ("txid:vout") across vault + payment keychains, from the BDK UTXO set,
    /// each paired with its confirmation height (`None` while unconfirmed).
    /// These are the only outputs that can hold our inscriptions/runes, so the ordinals sync can
    /// bulk-query exactly these via `POST /outputs` — one request instead of per-address/per-output.
    /// Callers must restrict the ord query to outpoints confirmed at heights ord has indexed:
    /// ord 404s the whole bulk request when ANY requested outpoint is unknown to it.
    pub fn collect_utxo_outpoints(&self) -> Vec<(String, Option<u32>)> {
        self.collect_utxo_snapshots()
            .into_iter()
            .map(|(outpoint, confirmation_height, _)| (outpoint, confirmation_height))
            .collect()
    }

    /// Wallet-owned UTXO outpoints paired with confirmation height and the
    /// trusted BDK value used to validate ord sat-range responses.
    pub fn collect_utxo_snapshots(&self) -> Vec<(String, Option<u32>, u64)> {
        let mut outpoints = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            for u in self.current_unspent(wallet) {
                let op = u.outpoint.to_string();
                if seen.insert(op.clone()) {
                    // Ord only indexes confirmed outputs, so callers need each outpoint's
                    // confirmation height to know whether ord can be expected to know it.
                    let confirmation_height = match &u.chain_position {
                        bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                            Some(anchor.block_id.height)
                        }
                        bdk_chain::ChainPosition::Unconfirmed { .. } => None,
                    };
                    outpoints.push((op, confirmation_height, u.txout.value.to_sat()));
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        outpoints
    }

    /// Update the wallet's internal inscription state.
    /// Call this AFTER fetching inscriptions successfully.
    pub fn apply_verified_ordinals_update(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        self.apply_verified_ordinals_update_with_rare_sats(
            inscriptions,
            protected_outpoints,
            rune_balances,
            std::collections::HashMap::new(),
            classified_outpoints,
            expected_chain_generation,
        )
    }

    /// Atomically apply verified inscriptions, runes, and rare-sat protection
    /// for the exact chain generation that produced the classification.
    pub fn apply_verified_ordinals_update_with_rare_sats(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        rare_sat_outpoints: std::collections::HashMap<
            bitcoin::OutPoint,
            crate::ordinals::client::RareSatSummary,
        >,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        // Preserve the legacy two-step API's rune state. Existing callers may
        // still publish per-outpoint rune holdings in a subsequent call.
        let outpoint_runes = self.outpoint_runes.clone();
        let rune_infos = self.rune_info_cache.clone();
        self.apply_complete_verified_ordinals_update_with_rare_sats(
            inscriptions,
            protected_outpoints,
            rune_balances,
            rare_sat_outpoints,
            outpoint_runes,
            rune_infos,
            classified_outpoints,
            expected_chain_generation,
        )
    }

    /// Atomically apply the complete verified Ordinals publication state.
    ///
    /// Hosts that resolve outpoint rune holdings separately must still join
    /// them here so [`Self::asset_data_generation`] advances only after the
    /// complete coherent asset snapshot has landed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_complete_verified_ordinals_update_with_rare_sats(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        mut protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        mut rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        rare_sat_outpoints: std::collections::HashMap<
            bitcoin::OutPoint,
            crate::ordinals::client::RareSatSummary,
        >,
        outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
        rune_infos: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        if expected_chain_generation != self.chain_state_generation {
            return Err(format!(
                "Stale ordinals update: expected chain generation {expected_chain_generation}, current generation is {}",
                self.chain_state_generation
            ));
        }
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying ordinals update: {} inscriptions received",
            inscriptions.len()
        );
        for inscription in &inscriptions {
            zinc_log_debug!(
                target: LOG_TARGET_BUILDER,
                "inscribed outpoint updated: {}",
                inscription.satpoint.outpoint
            );
        }

        // Ord cannot classify unconfirmed outputs (or confirmed outputs above its tip).
        // Treat every current wallet outpoint absent from the verified response as
        // protected until a later sync classifies it. This preserves the core safety
        // invariant without letting one unindexable output unlock the rest of the wallet.
        for (outpoint, _) in self.collect_utxo_outpoints() {
            if let Ok(outpoint) = outpoint.parse::<bitcoin::OutPoint>() {
                if !classified_outpoints.contains(&outpoint) {
                    protected_outpoints.insert(outpoint);
                }
            }
        }

        for balance in &mut rune_balances {
            if balance.id.is_none() {
                balance.id = rune_infos
                    .values()
                    .find(|info| info.spaced_rune == balance.rune)
                    .map(|info| info.id.clone());
            }
        }
        let mut rune_info_cache = self.rune_info_cache.clone();
        rune_info_cache.extend(rune_infos);
        let changed = self.inscribed_utxos != protected_outpoints
            || self.rare_sat_outpoints != rare_sat_outpoints
            || self.inscriptions != inscriptions
            || self.rune_balances != rune_balances
            || self.outpoint_runes != outpoint_runes
            || self.rune_info_cache != rune_info_cache
            || self.classified_outpoints != classified_outpoints
            || !self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation != Some(expected_chain_generation);

        self.inscribed_utxos = protected_outpoints;
        self.rare_sat_outpoints = rare_sat_outpoints;
        self.inscriptions = inscriptions;
        self.rune_balances = rune_balances;
        self.outpoint_runes = outpoint_runes;
        self.rune_info_cache = rune_info_cache;
        self.classified_outpoints = classified_outpoints;
        self.ordinals_verified = true;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = Some(expected_chain_generation);
        self.ordinals_observed_at_unix = Some(wasm_now_secs());
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "total inscribed_utxos set size: {}",
            self.inscribed_utxos.len()
        );
        Ok(self.inscriptions.len())
    }

    /// Apply per-outpoint rune holdings and rune metadata from a verified ord
    /// sync. Also back-fills canonical rune IDs onto the aggregated balances.
    pub fn apply_outpoint_rune_holdings(
        &mut self,
        outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
        rune_infos: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
    ) {
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying rune holdings: {} outpoints, {} rune infos",
            outpoint_runes.len(),
            rune_infos.len()
        );
        let mut rune_balances = self.rune_balances.clone();
        for balance in &mut rune_balances {
            if balance.id.is_none() {
                balance.id = rune_infos
                    .values()
                    .find(|info| info.spaced_rune == balance.rune)
                    .map(|info| info.id.clone());
            }
        }
        // Merge rather than replace: infos for runes no longer held remain
        // useful for resolveRuneInfo lookups.
        let mut rune_info_cache = self.rune_info_cache.clone();
        rune_info_cache.extend(rune_infos);
        if self.rune_balances != rune_balances
            || self.outpoint_runes != outpoint_runes
            || self.rune_info_cache != rune_info_cache
        {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
        self.rune_balances = rune_balances;
        self.outpoint_runes = outpoint_runes;
        self.rune_info_cache = rune_info_cache;
    }

    /// Apply cached inscription metadata from an untrusted caller boundary.
    ///
    /// This method updates metadata for UI rendering but intentionally does not
    /// mark the wallet's ordinals protection state as verified.
    pub fn apply_unverified_inscriptions_cache(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
    ) -> usize {
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying unverified inscription cache: {} inscriptions received",
            inscriptions.len()
        );

        let changed = !self.inscribed_utxos.is_empty()
            || !self.rare_sat_outpoints.is_empty()
            || self.inscriptions != inscriptions
            || !self.rune_balances.is_empty()
            || !self.outpoint_runes.is_empty()
            || self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation.is_some()
            || !self.classified_outpoints.is_empty();
        self.inscribed_utxos.clear();
        self.rare_sat_outpoints.clear();
        self.inscriptions = inscriptions;
        self.rune_balances.clear();
        self.outpoint_runes.clear();
        self.ordinals_verified = false;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = None;
        self.ordinals_observed_at_unix = None;
        self.classified_outpoints.clear();
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        self.inscriptions.len()
    }

    fn verify_ord_indexer_is_current(
        &mut self,
        ord_height: u32,
        wallet_height: u32,
    ) -> Result<(), String> {
        if ord_height < wallet_height.saturating_sub(1) {
            self.mark_ordinals_unverified();
            return Err(format!(
                "Ord Indexer is lagging! Ord: {ord_height}, Wallet: {wallet_height}. Safety lock engaged."
            ));
        }
        Ok(())
    }

    /// Refresh only ordinals protection outpoints (no inscription metadata details).
    pub async fn sync_ordinals_protection(&mut self, ord_url: &str) -> Result<usize, String> {
        self.invalidate_asset_state();
        let chain_generation = self.chain_state_generation;
        let client = crate::ordinals::OrdClient::new(ord_url.to_string());

        // 0. Fetch Ord Indexer Tip to check for lag
        let ord_height = client
            .get_indexing_height()
            .await
            .map_err(serialize_ord_error)?;

        // Get Wallet Tip (from Vault, which is always present)
        let wallet_height = self.vault_wallet.local_chain().tip().height();

        self.verify_ord_indexer_is_current(ord_height, wallet_height)?;

        let queryable_outpoints: Vec<String> = self
            .collect_utxo_outpoints()
            .into_iter()
            .filter_map(
                |(outpoint, confirmation_height)| match confirmation_height {
                    Some(height) if height <= ord_height => Some(outpoint),
                    _ => None,
                },
            )
            .collect();
        let classified_outpoints = queryable_outpoints
            .iter()
            .filter_map(|outpoint| outpoint.parse::<bitcoin::OutPoint>().ok())
            .collect();
        let resolved = client
            .resolve_assets_for_outpoints(&queryable_outpoints)
            .await
            .map_err(serialize_ord_error)?;

        let count = self.apply_complete_verified_ordinals_update_with_rare_sats(
            resolved.inscriptions,
            resolved.protected_outpoints,
            resolved.rune_balances,
            resolved.rare_sat_outpoints,
            resolved.outpoint_runes,
            resolved.rune_infos,
            classified_outpoints,
            chain_generation,
        )?;
        Ok(count)
    }

    /// Refresh inscription metadata used by UI and PSBT analysis.
    pub async fn sync_ordinals_metadata(&mut self, ord_url: &str) -> Result<usize, String> {
        let previous_metadata_complete = self.ordinals_metadata_complete;
        let previous_inscriptions = self.inscriptions.clone();
        let previous_rune_balances = self.rune_balances.clone();
        let generation_before = self.asset_data_generation;
        self.ordinals_metadata_complete = false;
        let addresses = self.collect_active_addresses();
        let client = crate::ordinals::OrdClient::new(ord_url.to_string());

        let fetched = async {
            let ord_height = client
                .get_indexing_height()
                .await
                .map_err(serialize_ord_error)?;
            let wallet_height = self.vault_wallet.local_chain().tip().height();
            self.verify_ord_indexer_is_current(ord_height, wallet_height)?;
            let rune_balances = client
                .get_rune_balances_for_addresses(&addresses)
                .await
                .map_err(serialize_ord_error)?;

            let mut all_inscriptions = Vec::new();
            for addr_str in addresses {
                let snapshot = client
                    .get_address_asset_snapshot(&addr_str)
                    .await
                    .map_err(serialize_ord_error)?;

                for inscription_id in snapshot.inscription_ids {
                    let inscription = client
                        .get_inscription_details(&inscription_id)
                        .await
                        .map_err(serialize_ord_error)?;
                    all_inscriptions.push(inscription);
                }
            }
            Ok::<_, String>((all_inscriptions, rune_balances))
        }
        .await;

        let (all_inscriptions, rune_balances) = match fetched {
            Ok(values) => values,
            Err(error) => {
                if previous_metadata_complete && self.asset_data_generation == generation_before {
                    self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
                }
                return Err(error);
            }
        };
        let changed = !previous_metadata_complete
            || previous_inscriptions != all_inscriptions
            || previous_rune_balances != rune_balances;
        self.inscriptions = all_inscriptions;
        self.rune_balances = rune_balances;
        self.ordinals_metadata_complete = true;
        if changed && self.asset_data_generation == generation_before {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        Ok(self.inscriptions.len())
    }

    /// Sync Ordinals (Inscriptions) to build the Shield logic.
    /// This keeps the legacy behavior by running protection and metadata refresh.
    pub async fn sync_ordinals(&mut self, ord_url: &str) -> Result<usize, String> {
        self.sync_ordinals_protection(ord_url).await?;
        self.sync_ordinals_metadata(ord_url).await
    }

    /// Return account summaries for the active wallet.
    pub fn get_accounts(&self, count: u32) -> Vec<Account> {
        self.accounts_in_range(0, count)
    }

    /// Derive a bounded page without deriving the preceding account prefix.
    /// Callers yield and check cancellation between pages; these identities
    /// carry no activity, discovery-completion or spendability assertion.
    pub fn get_account_range(&self, start: u32, count: u32) -> Result<Vec<Account>, String> {
        let end = start
            .checked_add(count)
            .ok_or("Invalid account preview range")?;
        if count == 0 || count > 8 || end > 100 {
            return Err("Invalid account preview range".into());
        }
        let accounts = self.accounts_in_range(start, end);
        if accounts.len() != count as usize
            || accounts
                .iter()
                .enumerate()
                .any(|(offset, account)| account.index != start + offset as u32)
        {
            return Err("Account preview range unavailable".into());
        }
        Ok(accounts)
    }

    fn accounts_in_range(&self, start: u32, end: u32) -> Vec<Account> {
        match &self.kind {
            WalletKind::WatchAddress(address) => {
                let taproot_address = address.to_string();
                let taproot_public_key = self.get_taproot_public_key(0).unwrap_or_default();
                vec![Account {
                    index: self.account_index,
                    label: format!("Account {}", self.account_index + 1),
                    taproot_address: taproot_address.clone(),
                    taproot_public_key: taproot_public_key.clone(),
                    payment_address: Some(taproot_address),
                    payment_public_key: Some(taproot_public_key),
                }]
            }
            WalletKind::Hardware { .. } => {
                let taproot_address = self.peek_taproot_address(0).to_string();
                let taproot_public_key = self.get_taproot_public_key(0).unwrap_or_default();
                let (payment_address, payment_public_key) = if self.scheme == AddressScheme::Dual {
                    (
                        self.peek_payment_address(0).map(|a| a.to_string()),
                        self.get_payment_public_key(0).ok(),
                    )
                } else {
                    (
                        Some(taproot_address.clone()),
                        Some(taproot_public_key.clone()),
                    )
                };
                vec![Account {
                    index: self.account_index,
                    label: format!("Account {}", self.account_index + 1),
                    taproot_address,
                    taproot_public_key,
                    payment_address,
                    payment_public_key,
                }]
            }
            WalletKind::Seed { master_xprv } => {
                let mut accounts = Vec::new();
                for i in start..end {
                    // Temporarily build a builder to derive addresses for other accounts
                    let builder = WalletBuilder::new(self.vault_wallet.network())
                        .kind(WalletKind::Seed {
                            master_xprv: *master_xprv,
                        })
                        .with_scheme(self.scheme)
                        .with_derivation_mode(self.derivation_mode)
                        .with_payment_address_type(self.payment_address_type)
                        .with_account_index(i);

                    if let Ok(zwallet) = builder.build() {
                        let taproot_address = zwallet.peek_taproot_address(0).to_string();
                        let taproot_public_key =
                            zwallet.get_taproot_public_key(0).unwrap_or_default();
                        let (payment_address, payment_public_key) =
                            if self.scheme == AddressScheme::Dual {
                                (
                                    zwallet.peek_payment_address(0).map(|a| a.to_string()),
                                    zwallet.get_payment_public_key(0).ok(),
                                )
                            } else {
                                (
                                    Some(taproot_address.clone()),
                                    Some(taproot_public_key.clone()),
                                )
                            };
                        accounts.push(Account {
                            index: i,
                            label: format!("Account {}", i + 1),
                            taproot_address,
                            taproot_public_key,
                            payment_address,
                            payment_public_key,
                        });
                    }
                }
                accounts
            }
        }
    }

    /// Return raw combined BDK balance across taproot and payment wallets.
    pub fn get_raw_balance(&self) -> bdk_wallet::Balance {
        let vault_bal = self.current_balance(&self.vault_wallet);
        if let Some(payment_wallet) = &self.payment_wallet {
            let pay_bal = self.current_balance(payment_wallet);
            bdk_wallet::Balance {
                immature: vault_bal.immature + pay_bal.immature,
                trusted_pending: vault_bal.trusted_pending + pay_bal.trusted_pending,
                untrusted_pending: vault_bal.untrusted_pending + pay_bal.untrusted_pending,
                confirmed: vault_bal.confirmed + pay_bal.confirmed,
            }
        } else {
            vault_bal
        }
    }

    /// Return an ordinals-aware balance view for display and spend checks.
    pub fn get_balance(&self) -> ZincBalance {
        let raw = self.get_raw_balance();

        // Robust Approach:
        let calc_balance = |wallet: &Wallet| {
            let mut bal = bdk_wallet::Balance::default();
            for utxo in self.current_unspent(wallet) {
                if self.inscribed_utxos.contains(&utxo.outpoint) {
                    zinc_log_debug!(
                        target: LOG_TARGET_BUILDER,
                        "skipping inscribed UTXO while calculating balance: {:?}",
                        utxo.outpoint
                    );
                    continue;
                }
                match utxo.keychain {
                    KeychainKind::Internal | KeychainKind::External => {
                        // This UTXO is safe. Add to balance.
                        match utxo.chain_position {
                            bdk_chain::ChainPosition::Confirmed { .. } => {
                                bal.confirmed += utxo.txout.value;
                            }
                            bdk_chain::ChainPosition::Unconfirmed { .. } => {
                                bal.trusted_pending += utxo.txout.value;
                            }
                        }
                    }
                }
            }
            bal
        };

        let mut safe_bal = calc_balance(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            let p_bal = calc_balance(w);
            safe_bal.confirmed += p_bal.confirmed;
            safe_bal.trusted_pending += p_bal.trusted_pending;
            safe_bal.untrusted_pending += p_bal.untrusted_pending;
            safe_bal.immature += p_bal.immature;
        }

        let display_spendable = if let Some(payment_wallet) = &self.payment_wallet {
            calc_balance(payment_wallet)
        } else {
            safe_bal.clone()
        };

        ZincBalance {
            total: raw.clone(),
            spendable: safe_bal.clone(),
            display_spendable,
            inscribed: raw
                .confirmed
                .to_sat()
                .saturating_sub(safe_bal.confirmed.to_sat())
                + raw
                    .trusted_pending
                    .to_sat()
                    .saturating_sub(safe_bal.trusted_pending.to_sat()), // Estimate
        }
    }

    /// List every wallet UTXO (taproot keychain, plus payment in dual mode), annotated for
    /// coin-control UIs: address, confirmations, inscription ids/offsets, and an estimate of
    /// salvageable cardinal sats. Spans all derived addresses in each keychain.
    pub fn list_utxos(&self) -> Vec<UtxoItem> {
        let tip = self.vault_wallet.local_chain().tip().height();
        let mut out = Vec::new();
        self.collect_utxos_from(&self.vault_wallet, "taproot", tip, &mut out);
        if let Some(w) = &self.payment_wallet {
            self.collect_utxos_from(w, "payment", tip, &mut out);
        }
        out
    }

    pub fn invalidate_interoperability_reviews(&mut self) {
        self.purchase_reviews.clear();
        self.generic_reviews.clear();
        self.generic_review_captures.clear();
        self.sale_reviews.clear();
        self.authorization_reviews.clear();
        self.dapp_read_generation = self.dapp_read_generation.wrapping_add(1);
    }

    pub(crate) fn owns_dapp_read_address(&self, address: &str) -> bool {
        Address::from_str(address)
            .ok()
            .and_then(|address| address.require_network(self.network()).ok())
            .is_some_and(|address| self.owns_output_script(&address.script_pubkey()))
    }

    /// Query only the active account's existing descriptor indexes, including spent
    /// receive and change scripts. This display helper does not derive/reveal keys,
    /// mutate persistence, perform network reads, or grant signing authority.
    /// A false result means absent from the current index, not globally unowned.
    pub fn indexed_address_ownership(&self, addresses: &[String]) -> Result<Vec<bool>, String> {
        if addresses.len() > 256 {
            return Err("Address ownership batch exceeds 256 entries".to_string());
        }
        addresses
            .iter()
            .map(|value| {
                if value.len() > 128 {
                    return Err("Invalid ownership address".to_string());
                }
                let address = Address::<NetworkUnchecked>::from_str(value)
                    .map_err(|_| "Invalid ownership address".to_string())?
                    .require_network(self.network())
                    .map_err(|_| "Ownership address network mismatch".to_string())?;
                Ok(match self.watched_address() {
                    Some(watched) => *watched == address,
                    None => self.owns_output_script(&address.script_pubkey()),
                })
            })
            .collect()
    }

    /// Return address-level candidates for dApp payment/ordinals role selection.
    ///
    /// External receive addresses are scanned for unused ordinals slots; internal/change
    /// addresses are included only when they already hold known UTXOs. Core owns eligibility
    /// so UI code does not infer safety from address strings or local UTXO summaries.
    pub fn dapp_address_candidates(&self, scan_depth: Option<u32>) -> Vec<DappAddressCandidate> {
        let scan_depth = scan_depth.unwrap_or(DEFAULT_DAPP_ADDRESS_SCAN_DEPTH).max(1);
        let mut out = Vec::new();

        self.collect_dapp_address_candidates_from(
            &self.vault_wallet,
            "taproot",
            "p2tr",
            86,
            scan_depth,
            &mut out,
        );

        if let Some(payment_wallet) = &self.payment_wallet {
            self.collect_dapp_address_candidates_from(
                payment_wallet,
                "payment",
                self.payment_provider_address_type(),
                self.dual_payment_purpose(),
                scan_depth,
                &mut out,
            );
        }

        out
    }

    fn collect_dapp_address_candidates_from(
        &self,
        wallet: &Wallet,
        wallet_role: &str,
        address_type: &str,
        purpose: u32,
        scan_depth: u32,
        out: &mut Vec<DappAddressCandidate>,
    ) {
        let scan_depth = if self.fixed_index().is_some() {
            1
        } else {
            scan_depth
        };
        let mut indexed_keychains: std::collections::BTreeSet<(KeychainKind, u32)> = (0
            ..scan_depth)
            .map(|offset| (KeychainKind::External, offset))
            .collect();
        for utxo in self.current_unspent(wallet) {
            indexed_keychains.insert((utxo.keychain, utxo.derivation_index));
        }

        let classification_complete = self.ordinals_verified && self.ordinals_metadata_complete;
        let is_taproot = address_type == "p2tr";
        let account = self.active_derivation_account();

        for (keychain, absolute_index) in indexed_keychains {
            let address = wallet
                .peek_address(keychain, absolute_index)
                .address
                .to_string();
            let chain = match keychain {
                KeychainKind::External => 0,
                KeychainKind::Internal => 1,
            };
            let keychain_label = match keychain {
                KeychainKind::External => "external",
                KeychainKind::Internal => "internal",
            };
            let public_key = self
                .derive_public_key_for_chain_internal(
                    purpose,
                    account,
                    chain,
                    self.key_index(absolute_index),
                )
                .ok();
            let mut clean_btc_sats = 0u64;
            let mut clean_confirmed_btc_sats = 0u64;
            let mut protected_asset_count = 0u32;
            let mut inscription_ids = Vec::new();

            for utxo in self.current_unspent(wallet) {
                if utxo.keychain != keychain || utxo.derivation_index != absolute_index {
                    continue;
                }

                let mut utxo_inscription_ids = Vec::new();
                for inscription in &self.inscriptions {
                    if inscription.satpoint.outpoint == utxo.outpoint {
                        utxo_inscription_ids.push(inscription.id.clone());
                    }
                }
                let is_protected = self.inscribed_utxos.contains(&utxo.outpoint)
                    || !utxo_inscription_ids.is_empty();

                if is_protected {
                    protected_asset_count = protected_asset_count
                        .saturating_add(utxo_inscription_ids.len().max(1) as u32);
                    inscription_ids.extend(utxo_inscription_ids);
                } else {
                    let value_sats = utxo.txout.value.to_sat();
                    clean_btc_sats = clean_btc_sats.saturating_add(value_sats);
                    if matches!(
                        utxo.chain_position,
                        bdk_chain::ChainPosition::Confirmed { .. }
                    ) {
                        clean_confirmed_btc_sats =
                            clean_confirmed_btc_sats.saturating_add(value_sats);
                    }
                }
            }

            inscription_ids.sort();
            inscription_ids.dedup();

            let has_clean_btc = clean_btc_sats > 0;
            let has_protected_assets = protected_asset_count > 0;
            let is_mixed = has_clean_btc && has_protected_assets;
            let eligible_payment =
                classification_complete && has_clean_btc && !has_protected_assets;
            let eligible_ordinals = classification_complete && is_taproot && !has_clean_btc;

            let payment_disabled_reason = if eligible_payment {
                None
            } else if !classification_complete {
                Some("Sync ordinals before connecting".to_string())
            } else if is_mixed {
                Some("Holds BTC and artifacts; split in coin control first".to_string())
            } else if has_protected_assets {
                Some("Holds inscriptions; split in coin control first".to_string())
            } else {
                Some("No spendable BTC".to_string())
            };

            let ordinals_disabled_reason = if eligible_ordinals {
                None
            } else if !classification_complete {
                Some("Sync ordinals before connecting".to_string())
            } else if !is_taproot {
                Some("Collectibles address must be Taproot".to_string())
            } else if is_mixed {
                Some("Holds BTC and artifacts; split in coin control first".to_string())
            } else if has_clean_btc {
                Some("Holds regular BTC; split in coin control first".to_string())
            } else {
                None
            };

            out.push(DappAddressCandidate {
                address,
                public_key,
                address_type: address_type.to_string(),
                wallet_role: wallet_role.to_string(),
                keychain: keychain_label.to_string(),
                derivation_index: self.key_index(absolute_index),
                clean_btc_sats,
                clean_confirmed_btc_sats,
                protected_asset_count,
                inscription_ids,
                classification_complete,
                eligible_payment,
                eligible_ordinals,
                payment_disabled_reason,
                ordinals_disabled_reason,
            });
        }
    }

    fn payment_provider_address_type(&self) -> &'static str {
        match self.payment_address_type {
            PaymentAddressType::NativeSegwit => "p2wpkh",
            PaymentAddressType::NestedSegwit => "p2sh",
            PaymentAddressType::Legacy => "p2pkh",
        }
    }

    fn find_owned_address(&self, address: &str, scan_depth: u32) -> Option<OwnedAddressMatch> {
        self.find_owned_address_with_fallback(address, |wallet, script, purpose| {
            self.scan_owned_address_in_wallet(wallet, script, purpose, scan_depth)
        })
    }

    /// Resolve ownership from this wallet's descriptor index before deriving anything.
    /// Keep the fallback explicit so tests can enforce zero scans for indexed addresses
    /// without machine-dependent timing assertions. No caller-supplied path is trusted.
    fn find_owned_address_with_fallback(
        &self,
        address: &str,
        fallback: impl FnOnce(&Wallet, &bitcoin::ScriptBuf, u32) -> Option<OwnedAddressMatch>,
    ) -> Option<OwnedAddressMatch> {
        let address = Address::<NetworkUnchecked>::from_str(address)
            .ok()?
            .require_network(self.vault_wallet.network())
            .ok()?;
        let (wallet, purpose) = match address.address_type()? {
            AddressType::P2tr => (&self.vault_wallet, 86),
            AddressType::P2wpkh
                if self.payment_address_type == PaymentAddressType::NativeSegwit =>
            {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            AddressType::P2sh if self.payment_address_type == PaymentAddressType::NestedSegwit => {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            AddressType::P2pkh if self.payment_address_type == PaymentAddressType::Legacy => {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            _ => return None,
        };
        let script = address.script_pubkey();
        if let Some((keychain, absolute_index)) = wallet.derivation_of_spk(script.clone()) {
            return Some(OwnedAddressMatch {
                purpose,
                keychain,
                absolute_index: self.key_index(absolute_index),
            });
        }
        fallback(wallet, &script, purpose)
    }

    /// Compatibility for valid addresses that have only been peeked or not yet
    /// discovered. Preserve the old receive/change ranges and known UTXO indices,
    /// but search only the matching script-type branch. Reuse each descriptor
    /// iterator and compare scripts instead of constructing address strings.
    fn scan_owned_address_in_wallet(
        &self,
        wallet: &Wallet,
        script: &bitcoin::ScriptBuf,
        purpose: u32,
        scan_depth: u32,
    ) -> Option<OwnedAddressMatch> {
        let scan_depth = if self.fixed_index().is_some() {
            1
        } else {
            scan_depth
        };
        let mut indexed_keychains: std::collections::BTreeSet<(KeychainKind, u32)> =
            std::collections::BTreeSet::new();
        for offset in 0..scan_depth.max(1) {
            indexed_keychains.insert((KeychainKind::External, offset));
            indexed_keychains.insert((KeychainKind::Internal, offset));
        }
        for utxo in self.current_unspent(wallet) {
            indexed_keychains.insert((utxo.keychain, utxo.derivation_index));
        }

        let mut external = wallet
            .spk_index()
            .unbounded_spk_iter(KeychainKind::External)?;
        let mut internal = wallet
            .spk_index()
            .unbounded_spk_iter(KeychainKind::Internal)?;
        let mut external_next = 0;
        let mut internal_next = 0;
        indexed_keychains
            .into_iter()
            .find_map(|(keychain, absolute_index)| {
                let (iter, next) = match keychain {
                    KeychainKind::External => (&mut external, &mut external_next),
                    KeychainKind::Internal => (&mut internal, &mut internal_next),
                };
                // BDK's nth skips directly to the requested child. Candidate
                // indices are sorted within each keychain by the BTreeSet.
                let (derived_index, candidate) =
                    iter.nth(absolute_index.saturating_sub(*next) as usize)?;
                *next = derived_index.saturating_add(1);
                if candidate == *script {
                    Some(OwnedAddressMatch {
                        purpose,
                        keychain,
                        absolute_index: self.key_index(absolute_index),
                    })
                } else {
                    None
                }
            })
    }

    /// Reveal selected dApp addresses so selections are included in persistence.
    pub fn confirm_dapp_address_selection(
        &mut self,
        payment_address: &str,
        ordinals_address: &str,
        scan_depth: Option<u32>,
    ) -> Result<(), String> {
        let scan_depth = scan_depth.unwrap_or(DEFAULT_DAPP_ADDRESS_SCAN_DEPTH).max(1);
        let payment_match = self
            .find_owned_address(payment_address, scan_depth)
            .ok_or_else(|| "Selected BTC address is not owned by this wallet".to_string())?;
        let ordinals_match = self
            .find_owned_address(ordinals_address, scan_depth)
            .ok_or_else(|| {
                "Selected collectibles address is not owned by this wallet".to_string()
            })?;

        self.reveal_address_match(payment_match)?;
        self.reveal_address_match(ordinals_match)?;
        Ok(())
    }

    fn reveal_address_match(&mut self, address_match: OwnedAddressMatch) -> Result<(), String> {
        let absolute_index = if self.fixed_index().is_some() {
            0
        } else {
            address_match.absolute_index
        };

        if address_match.purpose == 86 {
            let _revealed: Vec<_> = self
                .vault_wallet
                .reveal_addresses_to(address_match.keychain, absolute_index)
                .collect();
            return Ok(());
        }

        let payment_wallet = self
            .payment_wallet
            .as_mut()
            .ok_or_else(|| "Payment wallet not initialized".to_string())?;
        let _revealed: Vec<_> = payment_wallet
            .reveal_addresses_to(address_match.keychain, absolute_index)
            .collect();
        Ok(())
    }

    fn collect_utxos_from(&self, wallet: &Wallet, role: &str, tip: u32, out: &mut Vec<UtxoItem>) {
        for u in self.current_unspent(wallet) {
            let (confirmed, confirmations) = match &u.chain_position {
                bdk_chain::ChainPosition::Confirmed { anchor, .. } => (
                    true,
                    tip.saturating_sub(anchor.block_id.height).saturating_add(1),
                ),
                bdk_chain::ChainPosition::Unconfirmed { .. } => (false, 0),
            };

            let address = Some(
                wallet
                    .peek_address(u.keychain, u.derivation_index)
                    .address
                    .to_string(),
            );

            let is_inscribed = self.inscribed_utxos.contains(&u.outpoint);
            let mut inscription_ids = Vec::new();
            let mut inscription_offsets = Vec::new();
            for ins in &self.inscriptions {
                if ins.satpoint.outpoint == u.outpoint {
                    inscription_ids.push(ins.id.clone());
                    inscription_offsets.push(ins.satpoint.offset);
                }
            }
            let has_inscription = !inscription_ids.is_empty();
            let rare_sat_summary = self.rare_sat_outpoints.get(&u.outpoint);
            let has_rare_sats = rare_sat_summary.is_some();
            let rare_sat_count = rare_sat_summary.map_or(0, |summary| summary.count);
            let highest_rarity = rare_sat_summary.map(|summary| summary.highest_rarity.clone());
            let rare_sats = rare_sat_summary
                .map(|summary| summary.sats.clone())
                .unwrap_or_default();
            let value_sats = u.txout.value.to_sat();

            // Conservative estimate: only inscription-bearing UTXOs expose salvageable cardinal sats,
            // keeping MIN_SALVAGE_PADDING_SATS per inscription. Runes-only protected UTXOs report 0
            // (handled by dedicated flows). The Ordinal Shield re-verifies any salvage before signing.
            let cardinal_salvageable_sats = if has_inscription {
                value_sats.saturating_sub(inscription_ids.len() as u64 * MIN_SALVAGE_PADDING_SATS)
            } else {
                0
            };

            let keychain = match u.keychain {
                KeychainKind::Internal => "internal",
                KeychainKind::External => "external",
            };

            let runes = self
                .outpoint_runes
                .get(&u.outpoint)
                .map(|held| {
                    held.iter()
                        .map(|(id, amount)| self.enrich_rune_amount(id, *amount))
                        .collect()
                })
                .unwrap_or_default();

            out.push(UtxoItem {
                txid: u.outpoint.txid.to_string(),
                vout: u.outpoint.vout,
                value_sats,
                address,
                keychain: keychain.to_string(),
                wallet_role: role.to_string(),
                confirmed,
                confirmations,
                is_inscribed,
                has_inscription,
                has_rare_sats,
                rare_sat_count,
                highest_rarity,
                rare_sats,
                inscription_ids,
                inscription_offsets,
                cardinal_salvageable_sats,
                runes,
            });
        }
    }

    /// Resolve one of the wallet's own UTXOs (across taproot + payment keychains) to its `TxOut`.
    fn resolve_owned_txout(&self, op: &bitcoin::OutPoint) -> Option<bitcoin::TxOut> {
        let find = |w: &Wallet| {
            self.current_unspent(w)
                .find(|u| u.outpoint == *op)
                .map(|u| u.txout.clone())
        };
        find(&self.vault_wallet).or_else(|| self.payment_wallet.as_ref().and_then(find))
    }

    /// Resolve all authoritative facts needed to construct an inscription
    /// transfer without repeating Esplora and Ord lookups at review time.
    pub fn inscription_transfer_construction_snapshot(
        &self,
        inscription_ids: &[String],
    ) -> Result<InscriptionTransferConstructionSnapshot, String> {
        if inscription_ids.is_empty() {
            return Err("At least one inscription is required".to_string());
        }
        if self.is_syncing {
            return Err("Wallet sync is in progress".to_string());
        }
        if !self.asset_state_is_current() {
            return Err("Verified Ordinals state is not current".to_string());
        }
        let now_unix = wasm_now_secs();
        let chain_observed_at = self
            .chain_observed_at_unix
            .ok_or_else(|| "Wallet chain facts have not been refreshed".to_string())?;
        let ordinals_observed_at = self
            .ordinals_observed_at_unix
            .ok_or_else(|| "Verified Ordinals facts have not been refreshed".to_string())?;
        if chain_observed_at > now_unix
            || ordinals_observed_at > now_unix
            || now_unix.saturating_sub(chain_observed_at) > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
            || now_unix.saturating_sub(ordinals_observed_at)
                > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
        {
            return Err("Wallet construction facts are stale".to_string());
        }

        let mut seen_ids = std::collections::HashSet::new();
        let mut inscriptions = Vec::with_capacity(inscription_ids.len());
        let mut selected_outpoints = std::collections::HashSet::new();
        for inscription_id in inscription_ids {
            if !seen_ids.insert(inscription_id.as_str()) {
                return Err("Inscription transfer IDs must be unique".to_string());
            }
            let inscription = self
                .inscriptions
                .iter()
                .find(|candidate| candidate.id == *inscription_id)
                .ok_or_else(|| {
                    format!("Inscription is not in the verified wallet state: {inscription_id}")
                })?;
            let outpoint = inscription.satpoint.outpoint;
            if !self.inscribed_utxos.contains(&outpoint) {
                return Err(format!(
                    "Inscription outpoint is not protected by the verified wallet state: {outpoint}"
                ));
            }
            let txout = self.resolve_owned_txout(&outpoint).ok_or_else(|| {
                format!("Inscription output is no longer unspent by this wallet: {outpoint}")
            })?;
            if inscription
                .value
                .is_some_and(|value| value != txout.value.to_sat())
            {
                return Err(format!(
                    "Inscription postage does not match the owned output: {outpoint}"
                ));
            }
            selected_outpoints.insert(outpoint);
            inscriptions.push(InscriptionTransferInputFact {
                inscription_id: inscription.id.clone(),
                satpoint: inscription.satpoint.clone(),
                txout,
            });
        }

        let payment_script = self
            .peek_payment_address(0)
            .unwrap_or_else(|| self.peek_taproot_address(0))
            .script_pubkey();
        let mut fee_inputs = Vec::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
            for unspent in self.current_unspent(wallet) {
                let outpoint = unspent.outpoint;
                if !unspent.chain_position.is_confirmed()
                    || unspent.txout.script_pubkey != payment_script
                    || selected_outpoints.contains(&outpoint)
                    || !self.classified_outpoints.contains(&outpoint)
                    || self.inscribed_utxos.contains(&outpoint)
                    || self.rare_sat_outpoints.contains_key(&outpoint)
                    || self.outpoint_runes.contains_key(&outpoint)
                {
                    continue;
                }
                fee_inputs.push(InscriptionTransferFeeInputFact {
                    outpoint,
                    txout: unspent.txout,
                });
            }
        }
        fee_inputs.sort_by_key(InscriptionTransferFeeInputFact::outpoint);

        Ok(InscriptionTransferConstructionSnapshot {
            account_generation: self.account_generation,
            chain_state_generation: self.chain_state_generation,
            inscriptions,
            fee_inputs,
        })
    }

    /// Revalidate an earlier snapshot immediately before exposing its result.
    #[must_use]
    pub fn inscription_transfer_snapshot_is_current(
        &self,
        snapshot: &InscriptionTransferConstructionSnapshot,
    ) -> bool {
        if snapshot.account_generation != self.account_generation
            || snapshot.chain_state_generation != self.chain_state_generation
            || !self.asset_state_is_current()
        {
            return false;
        }
        let ids: Vec<String> = snapshot
            .inscriptions
            .iter()
            .map(|fact| fact.inscription_id.clone())
            .collect();
        self.inscription_transfer_construction_snapshot(&ids)
            .is_ok_and(|current| {
                current.inscriptions == snapshot.inscriptions
                    && current.fee_inputs == snapshot.fee_inputs
            })
    }

    /// Build an unsigned "sat surgery" / salvage PSBT: spend the given inscription-bearing UTXOs and
    /// recover their cardinal (non-inscription) sats, keeping each inscription in its own
    /// `target_postage` output sent to `ordinals_address`; the recovered remainder (minus fee) goes to
    /// `destination`.
    ///
    /// Outputs are hand-ordered (postage outputs first, then recovery) so the inscription sats — assumed
    /// at offset 0 of each input — land in the padded outputs. This assumption is NOT trusted blindly:
    /// the caller MUST run the Ordinal Shield (`analyze_psbt`) on the result and refuse to sign if any
    /// inscription would move/burn (the shield uses real satpoint offsets).
    pub fn plan_salvage_tx(
        &self,
        outpoints: &[bitcoin::OutPoint],
        fee_rate: FeeRate,
        target_postage: u64,
        ordinals_address: &Address,
        destination: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No UTXOs selected for salvage".to_string(),
            ));
        }

        // Dust floor: 546 sats clears every standard output type and matches our postage target.
        let dust = target_postage.max(546);

        // Resolve each selected UTXO together with the offset of its (single) inscription.
        struct SalvageInput {
            op: bitcoin::OutPoint,
            txo: TxOut,
            offset: u64,
        }
        let mut metas: Vec<SalvageInput> = Vec::new();
        for op in outpoints {
            if self.rare_sat_outpoints.contains_key(op) {
                return Err(ZincError::WalletError(
                    "Rare sats are protected and cannot be used by salvage".to_string(),
                ));
            }
            let txo = self
                .resolve_owned_txout(op)
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            let mut offsets: Vec<u64> = self
                .inscriptions
                .iter()
                .filter(|ins| ins.satpoint.outpoint == *op)
                .map(|ins| ins.satpoint.offset)
                .collect();
            offsets.sort_unstable();
            // Multiple inscriptions in one UTXO can't each be padded without modelling every sat
            // boundary; refuse here (the user can salvage it alone) rather than risk moving one.
            if offsets.len() > 1 {
                return Err(ZincError::WalletError(format!(
                    "UTXO {op} holds multiple inscriptions; salvage it on its own"
                )));
            }
            let offset = offsets.first().copied().unwrap_or(0);
            let value = txo.value.to_sat();
            if offset.saturating_add(target_postage) > value {
                return Err(ZincError::WalletError(format!(
                    "Inscription in {op} sits too close to the UTXO end to pad to {target_postage} sats"
                )));
            }
            metas.push(SalvageInput {
                op: *op,
                txo,
                offset,
            });
        }

        // Place the input with the largest trailing cardinal LAST: only the final output's value is
        // reduced by the fee, and that reduction must never shift an earlier inscription's sat.
        metas.sort_by_key(|m| {
            m.txo
                .value
                .to_sat()
                .saturating_sub(m.offset + target_postage)
        });

        let ord_spk = ordinals_address.script_pubkey();
        let dest_spk = destination.script_pubkey();

        // Partition every input's sats, IN STREAM ORDER, into outputs:
        //   [lead cardinal -> dest] [postage (holds the inscription sat) -> ord] [trail cardinal -> dest]
        // Bitcoin assigns sats to outputs in input order, so this is the only layout that keeps each
        // inscription inside its own padded output. Sub-dust lead/trail is folded into that input's
        // postage (a little extra padding) — never dropped mid-stream, which would shift later sats.
        // The bool marks cardinal (dest) outputs; the fee comes out of the final one.
        let mut segments: Vec<(u64, ScriptBuf, bool)> = Vec::new();
        for m in &metas {
            let value = m.txo.value.to_sat();
            let offset = m.offset;
            let trail = value - offset - target_postage;
            let mut postage = target_postage;
            if offset >= dust {
                segments.push((offset, dest_spk.clone(), true));
            } else {
                postage += offset; // fold sub-dust lead: postage window now starts at sat 0
            }
            if trail >= dust {
                segments.push((postage, ord_spk.clone(), false));
                segments.push((trail, dest_spk.clone(), true));
            } else {
                segments.push((postage + trail, ord_spk.clone(), false)); // fold sub-dust trail
            }
        }

        // Fee from a dummy tx with the real witnesses + the real output set.
        let mut dummy_inputs: Vec<TxIn> = Vec::with_capacity(metas.len());
        for m in &metas {
            let mut input = TxIn {
                previous_output: m.op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if m.txo.script_pubkey.is_p2tr() {
                input.witness.push(vec![0u8; 64]);
            } else {
                input.witness.push(vec![0u8; 72]);
                input.witness.push(vec![0u8; 33]);
            }
            dummy_inputs.push(input);
        }
        let dummy_outputs: Vec<TxOut> = segments
            .iter()
            .map(|(v, spk, _)| TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: spk.clone(),
            })
            .collect();
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: dummy_inputs,
            output: dummy_outputs,
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        // The final output must be cardinal, so the fee never touches a postage (inscription) output.
        let last_idx = segments.len() - 1;
        if !segments[last_idx].2 {
            return Err(ZincError::WalletError(
                "Selected inscriptions have no cardinal sats above the dust threshold to salvage"
                    .to_string(),
            ));
        }
        let last_after_fee = segments[last_idx].0.checked_sub(fee).ok_or_else(|| {
            ZincError::WalletError(format!(
                "Salvage is too small to cover the network fee ({fee} sats)"
            ))
        })?;

        let mut outputs: Vec<TxOut> = Vec::with_capacity(segments.len());
        for (i, (v, spk, _)) in segments.iter().enumerate() {
            if i == last_idx {
                // Drop the final cardinal output if the fee leaves it below dust (absorbed into the
                // fee); dropping the LAST output never shifts an inscription.
                if last_after_fee >= dust {
                    outputs.push(TxOut {
                        value: Amount::from_sat(last_after_fee),
                        script_pubkey: spk.clone(),
                    });
                }
            } else {
                outputs.push(TxOut {
                    value: Amount::from_sat(*v),
                    script_pubkey: spk.clone(),
                });
            }
        }
        if outputs.is_empty() {
            return Err(ZincError::WalletError(
                "Salvage produced no spendable outputs".to_string(),
            ));
        }

        let real_inputs: Vec<TxIn> = metas
            .iter()
            .map(|m| TxIn {
                previous_output: m.op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: real_inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx)
            .map_err(|e| ZincError::WalletError(format!("Failed to build salvage PSBT: {e}")))?;
        for (i, m) in metas.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(m.txo.clone());
        }
        Ok(psbt)
    }

    /// Build an unsigned consolidation PSBT: sweep the given (cardinal-only) UTXOs into a single
    /// output at `destination`, minus fee. Refuses any inscription/rune-protected outpoint as a
    /// defense-in-depth check (the caller should only pass clean UTXOs).
    pub fn plan_consolidate_tx(
        &self,
        outpoints: &[bitcoin::OutPoint],
        fee_rate: FeeRate,
        destination: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // The inscribed-outpoint refusal below is only as good as the ord data
        // behind `inscribed_utxos`; without a verified sync that set can be
        // empty while inscriptions sit in the selection, so a sweep would burn
        // their postage. Same safety lock as plan_salvage_tx / send-with-salvage.
        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No UTXOs selected for consolidation".to_string(),
            ));
        }

        let mut resolved: Vec<(bitcoin::OutPoint, TxOut)> = Vec::new();
        for op in outpoints {
            if self.inscribed_utxos.contains(op) {
                return Err(ZincError::WalletError(format!(
                    "Refusing to consolidate a protected (inscription/rune) UTXO: {op}"
                )));
            }
            let txo = self
                .resolve_owned_txout(op)
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            resolved.push((*op, txo));
        }

        let total_input: u64 = resolved.iter().map(|(_, t)| t.value.to_sat()).sum();
        let dest_spk = destination.script_pubkey();

        let mut dummy_inputs = Vec::new();
        for (op, txo) in &resolved {
            let mut input = TxIn {
                previous_output: *op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if txo.script_pubkey.is_p2tr() {
                input.witness.push(vec![0u8; 64]);
            } else {
                input.witness.push(vec![0u8; 72]);
                input.witness.push(vec![0u8; 33]);
            }
            dummy_inputs.push(input);
        }
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: dummy_inputs.clone(),
            output: vec![TxOut {
                value: Amount::from_sat(total_input),
                script_pubkey: dest_spk.clone(),
            }],
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        let consolidated = total_input
            .checked_sub(fee)
            .filter(|v| *v >= 546)
            .ok_or_else(|| {
                ZincError::WalletError(format!(
                    "Insufficient funds for consolidation: input {total_input}, fee {fee}"
                ))
            })?;

        let mut inputs = dummy_inputs;
        for input in &mut inputs {
            input.witness = Witness::new();
        }
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs,
            output: vec![TxOut {
                value: Amount::from_sat(consolidated),
                script_pubkey: dest_spk,
            }],
        };

        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| {
            ZincError::WalletError(format!("Failed to build consolidation PSBT: {e}"))
        })?;
        for (i, (_, txo)) in resolved.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(txo.clone());
        }
        Ok(psbt)
    }

    /// Parse string inputs and return a base64 consolidation PSBT.
    pub fn plan_consolidate_base64(
        &self,
        outpoints: &[String],
        fee_rate_sat_vb: f64,
        destination: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let dest_addr = Address::from_str(destination)
            .map_err(|e| ZincError::ConfigError(format!("Invalid destination address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Destination address network mismatch: {e}"))
            })?;
        let mut ops = Vec::with_capacity(outpoints.len());
        for s in outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_consolidate_tx(&ops, fee_rate, &dest_addr)?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Build an unsigned "smart send" PSBT that pays `recipient` `amount_sats`, automatically salvaging
    /// any inscription-bearing UTXOs among `input_outpoints` (their cardinal sats help fund the send).
    ///
    /// Each inscribed input is padded inside its own postage output at the inscription's real sat
    /// offset; the recipient + change are paid from the contiguous cardinal at the tail (the
    /// largest inscribed input's trailing cardinal — placed last — plus the clean inputs), and every
    /// earlier inscribed input's cardinal returns to the wallet as its own change. The caller MUST
    /// still verify the result with `analyze_psbt` before signing.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send_with_salvage_tx(
        &self,
        input_outpoints: &[bitcoin::OutPoint],
        recipient: &Address,
        amount_sats: u64,
        fee_rate: FeeRate,
        target_postage: u64,
        ordinals_address: &Address,
        change_address: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if input_outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No inputs provided for send".to_string(),
            ));
        }
        if amount_sats == 0 {
            return Err(ZincError::WalletError(
                "Send amount must be greater than zero".to_string(),
            ));
        }

        // Resolve every input together with the offset of its inscription (clean inputs carry none).
        let dust = target_postage.max(546);
        struct SendInput {
            op: bitcoin::OutPoint,
            txo: TxOut,
            offset: u64,
        }
        let mut inscribed: Vec<SendInput> = Vec::new();
        let mut clean: Vec<SendInput> = Vec::new();
        for op in input_outpoints {
            if self.rare_sat_outpoints.contains_key(op) {
                return Err(ZincError::WalletError(
                    "Rare sats are protected and cannot be used by send-with-salvage".to_string(),
                ));
            }
            let txo = self
                .resolve_owned_txout(op)
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            if self.inscribed_utxos.contains(op) {
                let mut offsets: Vec<u64> = self
                    .inscriptions
                    .iter()
                    .filter(|ins| ins.satpoint.outpoint == *op)
                    .map(|ins| ins.satpoint.offset)
                    .collect();
                offsets.sort_unstable();
                if offsets.len() > 1 {
                    return Err(ZincError::WalletError(format!(
                        "UTXO {op} holds multiple inscriptions; salvage it on its own first"
                    )));
                }
                let offset = offsets.first().copied().unwrap_or(0);
                if offset.saturating_add(target_postage) > txo.value.to_sat() {
                    return Err(ZincError::WalletError(format!(
                        "Inscription in {op} sits too close to the UTXO end to pad to {target_postage} sats"
                    )));
                }
                inscribed.push(SendInput {
                    op: *op,
                    txo,
                    offset,
                });
            } else {
                clean.push(SendInput {
                    op: *op,
                    txo,
                    offset: 0,
                });
            }
        }

        // Largest trailing cardinal LAST among inscribed inputs, right before the clean inputs: only
        // that last inscribed input's trail + the clean inputs form the contiguous cardinal run the
        // recipient + change are paid from. Every earlier inscribed input's cardinal is stranded
        // between postage outputs and returns to the wallet as its own change.
        inscribed.sort_by_key(|m| {
            m.txo
                .value
                .to_sat()
                .saturating_sub(m.offset + target_postage)
        });
        let ordered: Vec<&SendInput> = inscribed.iter().chain(clean.iter()).collect();

        let ord_spk = ordinals_address.script_pubkey();
        let recipient_spk = recipient.script_pubkey();
        let change_spk = change_address.script_pubkey();

        let build_inputs = || {
            ordered
                .iter()
                .map(|m| {
                    let mut input = TxIn {
                        previous_output: m.op,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    };
                    if m.txo.script_pubkey.is_p2tr() {
                        input.witness.push(vec![0u8; 64]);
                    } else {
                        input.witness.push(vec![0u8; 72]);
                        input.witness.push(vec![0u8; 33]);
                    }
                    input
                })
                .collect::<Vec<_>>()
        };

        // Leading outputs (everything before the recipient/change pool): each inscribed input's padded
        // postage in stream order, plus any stranded cardinal as self-change. The last inscribed input
        // emits only its postage — its trailing cardinal flows into the spend pool below. Sub-dust
        // lead/trail is folded into that input's postage rather than dropped (which would shift sats).
        let mut leading: Vec<TxOut> = Vec::new();
        let inscribed_count = inscribed.len();
        for (idx, m) in inscribed.iter().enumerate() {
            let value = m.txo.value.to_sat();
            let offset = m.offset;
            let trail = value - offset - target_postage;
            let mut postage = target_postage;
            if offset >= dust {
                leading.push(TxOut {
                    value: Amount::from_sat(offset),
                    script_pubkey: change_spk.clone(),
                });
            } else {
                postage += offset;
            }
            if idx + 1 == inscribed_count {
                leading.push(TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: ord_spk.clone(),
                });
            } else if trail >= dust {
                leading.push(TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: ord_spk.clone(),
                });
                leading.push(TxOut {
                    value: Amount::from_sat(trail),
                    script_pubkey: change_spk.clone(),
                });
            } else {
                leading.push(TxOut {
                    value: Amount::from_sat(postage + trail),
                    script_pubkey: ord_spk.clone(),
                });
            }
        }

        // Contiguous spendable pool at the tail: last inscribed input's trail + all clean inputs.
        let last_trail = inscribed
            .last()
            .map_or(0, |m| m.txo.value.to_sat() - m.offset - target_postage);
        let clean_total: u64 = clean.iter().map(|m| m.txo.value.to_sat()).sum();
        let pool = last_trail + clean_total;

        // Fee from a dummy tx with the leading outputs + recipient + a change placeholder (worst case).
        let mut dummy_out = leading.clone();
        dummy_out.push(TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: recipient_spk.clone(),
        });
        dummy_out.push(TxOut {
            value: Amount::from_sat(0),
            script_pubkey: change_spk.clone(),
        });
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: build_inputs(),
            output: dummy_out,
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        let change = pool.checked_sub(amount_sats + fee).ok_or_else(|| {
            ZincError::WalletError(format!(
                "Insufficient funds: the amount must be covered by the largest inscription's cardinal sats plus clean UTXOs (have {pool}, need {} = amount {amount_sats} + fee {fee})",
                amount_sats + fee
            ))
        })?;

        let mut outputs = leading;
        outputs.push(TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: recipient_spk,
        });
        // Keep a change output only if it clears dust; otherwise the remainder is absorbed into the fee.
        if change >= dust {
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: change_spk,
            });
        }

        let mut real_inputs = build_inputs();
        for input in &mut real_inputs {
            input.witness = Witness::new();
        }
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: real_inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx)
            .map_err(|e| ZincError::WalletError(format!("Failed to build send PSBT: {e}")))?;
        for (i, m) in ordered.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(m.txo.clone());
        }
        Ok(psbt)
    }

    /// Parse string inputs and return a base64 smart-send (send-with-salvage) PSBT.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send_with_salvage_base64(
        &self,
        input_outpoints: &[String],
        recipient: &str,
        amount_sats: u64,
        fee_rate_sat_vb: f64,
        target_postage: u64,
        ordinals_address: &str,
        change_address: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let parse_addr = |s: &str, what: &str| -> Result<Address, ZincError> {
            Address::from_str(s)
                .map_err(|e| ZincError::ConfigError(format!("Invalid {what} address: {e}")))?
                .require_network(network)
                .map_err(|e| {
                    ZincError::ConfigError(format!("{what} address network mismatch: {e}"))
                })
        };
        let recipient_addr = parse_addr(recipient, "recipient")?;
        let ord_addr = parse_addr(ordinals_address, "ordinals")?;
        let change_addr = parse_addr(change_address, "change")?;
        let mut ops = Vec::with_capacity(input_outpoints.len());
        for s in input_outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_send_with_salvage_tx(
            &ops,
            &recipient_addr,
            amount_sats,
            fee_rate,
            target_postage,
            &ord_addr,
            &change_addr,
        )?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Parse string inputs (outpoints `txid:vout`, addresses, fee rate) and return a base64 salvage PSBT.
    pub fn plan_salvage_base64(
        &self,
        outpoints: &[String],
        fee_rate_sat_vb: f64,
        target_postage: u64,
        ordinals_address: &str,
        destination: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let ord_addr = Address::from_str(ordinals_address)
            .map_err(|e| ZincError::ConfigError(format!("Invalid ordinals address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Ordinals address network mismatch: {e}"))
            })?;
        let dest_addr = Address::from_str(destination)
            .map_err(|e| ZincError::ConfigError(format!("Invalid destination address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Destination address network mismatch: {e}"))
            })?;
        let mut ops = Vec::with_capacity(outpoints.len());
        for s in outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_salvage_tx(&ops, fee_rate, target_postage, &ord_addr, &dest_addr)?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Build an unsigned sat-aware extraction PSBT for exactly one rare-sat UTXO.
    ///
    /// The selected output is the first input. Its complete sat stream is emitted
    /// before any fee-funding change, partitioned into cardinal prefix, one
    /// protected asset output, and cardinal suffix. The protected interval spans
    /// every rare sat and inscription in the source output, so an inscription
    /// bound to a rare sat moves with it instead of being rejected or detached.
    /// Clean wallet UTXOs appended after the protected input pay the fee.
    pub fn plan_extract_rare_sats_tx(
        &self,
        outpoint: &bitcoin::OutPoint,
        fee_rate: FeeRate,
        target_postage: u64,
        protected_address: &Address,
        change_address: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified || !self.ordinals_metadata_complete {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if protected_address.address_type() != Some(bitcoin::AddressType::P2tr) {
            return Err(ZincError::ConfigError(
                "Rare sats must be extracted to a Taproot address".to_string(),
            ));
        }
        let selected = self.resolve_owned_txout(outpoint).ok_or_else(|| {
            ZincError::WalletError(format!("UTXO not found in wallet: {outpoint}"))
        })?;
        let rare = self.rare_sat_outpoints.get(outpoint).ok_or_else(|| {
            ZincError::WalletError(
                "Selected output does not contain verified rare sats".to_string(),
            )
        })?;
        if rare.sats.is_empty() || rare.sats.len() as u64 != rare.count {
            return Err(ZincError::WalletError(
                "Rare-sat positions are incomplete; retry Ordinals sync".to_string(),
            ));
        }
        if self
            .outpoint_runes
            .get(outpoint)
            .is_some_and(|runes| !runes.is_empty())
        {
            return Err(ZincError::WalletError(
                "This output also contains Runes; move the Runes before extracting rare sats"
                    .to_string(),
            ));
        }

        let value = selected.value.to_sat();
        let mut protected_offsets = rare.sats.iter().map(|sat| sat.offset).collect::<Vec<_>>();
        protected_offsets.extend(
            self.inscriptions
                .iter()
                .filter(|inscription| inscription.satpoint.outpoint == *outpoint)
                .map(|inscription| inscription.satpoint.offset),
        );
        protected_offsets.sort_unstable();
        let first = *protected_offsets
            .first()
            .ok_or_else(|| ZincError::WalletError("No protected sats found".to_string()))?;
        let last = *protected_offsets.last().unwrap_or(&first);
        if last >= value {
            return Err(ZincError::WalletError(
                "Protected sat offset exceeds the selected output".to_string(),
            ));
        }

        let protected_postage = target_postage.max(546);
        let dust = protected_postage;
        let zone_start = if first >= dust { first } else { 0 };
        let requested_end = last
            .checked_add(protected_postage)
            .ok_or_else(|| ZincError::WalletError("Protected postage overflow".to_string()))?;
        let mut zone_end = requested_end.min(value);
        if value.saturating_sub(zone_end) < dust {
            zone_end = value;
        }
        let protected_value = zone_end.saturating_sub(zone_start);
        if protected_value < dust {
            return Err(ZincError::WalletError(
                "Selected output is too small to create a protected rare-sat output".to_string(),
            ));
        }

        let protected_spk = protected_address.script_pubkey();
        let change_spk = change_address.script_pubkey();
        let mut selected_outputs = Vec::new();
        if zone_start > 0 {
            selected_outputs.push(TxOut {
                value: Amount::from_sat(zone_start),
                script_pubkey: change_spk.clone(),
            });
        }
        selected_outputs.push(TxOut {
            value: Amount::from_sat(protected_value),
            script_pubkey: protected_spk,
        });
        if zone_end < value {
            selected_outputs.push(TxOut {
                value: Amount::from_sat(value - zone_end),
                script_pubkey: change_spk.clone(),
            });
        }

        let mut fee_candidates = Vec::<(bitcoin::OutPoint, TxOut)>::new();
        let mut collect = |wallet: &Wallet| {
            for candidate in self.current_unspent(wallet) {
                if candidate.outpoint == *outpoint
                    || self.inscribed_utxos.contains(&candidate.outpoint)
                    || !matches!(
                        candidate.chain_position,
                        bdk_chain::ChainPosition::Confirmed { .. }
                    )
                {
                    continue;
                }
                fee_candidates.push((candidate.outpoint, candidate.txout));
            }
        };
        collect(&self.vault_wallet);
        if let Some(wallet) = &self.payment_wallet {
            collect(wallet);
        }
        fee_candidates.sort_by(|left, right| {
            left.1
                .value
                .cmp(&right.1.value)
                .then_with(|| left.0.to_string().cmp(&right.0.to_string()))
        });

        let make_input = |op: bitcoin::OutPoint, txo: &TxOut, dummy: bool| {
            let mut input = TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if dummy {
                if txo.script_pubkey.is_p2tr() {
                    input.witness.push(vec![0u8; 64]);
                } else {
                    input.witness.push(vec![0u8; 72]);
                    input.witness.push(vec![0u8; 33]);
                }
            }
            input
        };

        let mut funding = Vec::<(bitcoin::OutPoint, TxOut)>::new();
        let (fee, funding_total) = loop {
            let funding_total = funding
                .iter()
                .map(|(_, txo)| txo.value.to_sat())
                .sum::<u64>();
            let mut dummy_outputs = selected_outputs.clone();
            dummy_outputs.push(TxOut {
                value: Amount::from_sat(0),
                script_pubkey: change_spk.clone(),
            });
            let mut dummy_inputs = vec![make_input(*outpoint, &selected, true)];
            dummy_inputs.extend(funding.iter().map(|(op, txo)| make_input(*op, txo, true)));
            let dummy = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: dummy_inputs,
                output: dummy_outputs,
            };
            let fee = fee_for_vsize(fee_rate, dummy.vsize() as u64);
            if funding_total >= fee {
                break (fee, funding_total);
            }
            let next = fee_candidates.get(funding.len()).cloned().ok_or_else(|| {
                ZincError::WalletError(
                    "A clean confirmed BTC output is required to pay the extraction fee"
                        .to_string(),
                )
            })?;
            funding.push(next);
        };

        let mut outputs = selected_outputs;
        let funding_change = funding_total.saturating_sub(fee);
        if funding_change >= dust {
            outputs.push(TxOut {
                value: Amount::from_sat(funding_change),
                script_pubkey: change_spk,
            });
        }

        let mut inputs = vec![make_input(*outpoint, &selected, false)];
        inputs.extend(funding.iter().map(|(op, txo)| make_input(*op, txo, false)));
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|error| {
            ZincError::WalletError(format!("Failed to build rare-sat extraction PSBT: {error}"))
        })?;
        psbt.inputs[0].witness_utxo = Some(selected);
        for (index, (_, txo)) in funding.into_iter().enumerate() {
            psbt.inputs[index + 1].witness_utxo = Some(txo);
        }
        Ok(psbt)
    }

    /// Parse an extraction request and return a base64 unsigned PSBT.
    pub fn plan_extract_rare_sats_base64(
        &self,
        outpoint: &str,
        fee_rate_sat_vb: f64,
        target_postage: u64,
        protected_address: &str,
        change_address: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let parse_address = |value: &str, label: &str| -> Result<Address, ZincError> {
            Address::from_str(value)
                .map_err(|error| {
                    ZincError::ConfigError(format!("Invalid {label} address: {error}"))
                })?
                .require_network(network)
                .map_err(|error| {
                    ZincError::ConfigError(format!("{label} address network mismatch: {error}"))
                })
        };
        let outpoint = bitcoin::OutPoint::from_str(outpoint)
            .map_err(|error| ZincError::ConfigError(format!("Invalid outpoint: {error}")))?;
        let protected_address = parse_address(protected_address, "protected")?;
        let change_address = parse_address(change_address, "change")?;
        let psbt = self.plan_extract_rare_sats_tx(
            &outpoint,
            fee_rate,
            target_postage,
            &protected_address,
            &change_address,
        )?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Construct an ord-compatible Rune transfer and prove its allocation
    /// before returning it. Input and output selection mirrors ord's wallet:
    /// Rune UTXOs are accumulated in outpoint order, inscription-bearing
    /// outputs are excluded, and a runestone plus Rune-change output is only
    /// emitted when target or non-target Rune change must return to the wallet.
    pub fn create_rune_transfer(
        &self,
        request: &CreateRuneTransferRequest,
    ) -> Result<RuneTransferResult, ZincError> {
        self.create_rune_transfer_with_watch_policy(request, false)
    }

    /// Construct a Rune transfer from an authenticated Companion descriptor.
    ///
    /// Companion wallets are watch-only on desktop, but unlike legacy watch
    /// imports they carry the complete wallet descriptors and verified Ordinals
    /// state required to build and independently validate an unsigned PSBT. The
    /// resulting transaction must still be reviewed and signed on the paired
    /// phone through the Companion protocol.
    pub fn create_companion_rune_transfer(
        &self,
        request: &CreateRuneTransferRequest,
    ) -> Result<RuneTransferResult, ZincError> {
        self.create_rune_transfer_with_watch_policy(request, true)
    }

    fn create_rune_transfer_with_watch_policy(
        &self,
        request: &CreateRuneTransferRequest,
        allow_watch: bool,
    ) -> Result<RuneTransferResult, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};
        use ordinals::{Artifact, Edict, RuneId, Runestone};
        use std::collections::{BTreeMap, BTreeSet};

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if self.kind.is_watch() && !allow_watch {
            return Err(ZincError::CapabilityMissing);
        }

        let rune_id = request.rune_id.parse::<RuneId>().map_err(|e| {
            ZincError::ConfigError(format!("Invalid Rune ID `{}`: {e}", request.rune_id))
        })?;
        let amount = request.amount.parse::<u128>().map_err(|e| {
            ZincError::ConfigError(format!("Invalid Rune amount `{}`: {e}", request.amount))
        })?;
        if amount == 0 {
            return Err(ZincError::ConfigError(
                "Rune amount must be greater than zero".to_string(),
            ));
        }
        let fee_rate = fee_rate_from_sat_per_vb_f64(request.fee_rate_sat_vb)?;
        let recipient = Address::from_str(&request.recipient)
            .map_err(|e| ZincError::ConfigError(format!("Invalid recipient address: {e}")))?
            .require_network(self.vault_wallet.network())
            .map_err(|e| ZincError::ConfigError(format!("Recipient network mismatch: {e}")))?;

        let mut owned: BTreeMap<bitcoin::OutPoint, TxOut> = BTreeMap::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            owned.insert(utxo.outpoint, utxo.txout.clone());
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                owned.insert(utxo.outpoint, utxo.txout.clone());
            }
        }

        let inscription_outpoints: BTreeSet<bitcoin::OutPoint> = self
            .inscriptions
            .iter()
            .map(|inscription| inscription.satpoint.outpoint)
            .collect();
        let canonical_id = rune_id.to_string();
        let mut rune_inputs: Vec<(bitcoin::OutPoint, TxOut)> = Vec::new();
        let mut input_rune_balances: BTreeMap<RuneId, u128> = BTreeMap::new();
        let mut rare_sat_rune_value_blocked = false;

        let mut rune_candidates: Vec<_> = self.outpoint_runes.iter().collect();
        rune_candidates.sort_by_key(|(outpoint, _)| **outpoint);
        for (outpoint, held) in rune_candidates {
            let target_on_output = held
                .iter()
                .filter(|(id, _)| id == &canonical_id)
                .try_fold(0_u128, |total, (_, value)| total.checked_add(*value))
                .ok_or_else(|| ZincError::WalletError("Rune balance overflow".to_string()))?;
            if target_on_output == 0 {
                continue;
            }
            if self.rare_sat_outpoints.contains_key(outpoint) {
                rare_sat_rune_value_blocked = true;
                continue;
            }
            if inscription_outpoints.contains(outpoint) {
                continue;
            }
            let txout = owned.get(outpoint).cloned().ok_or_else(|| {
                ZincError::WalletError(format!(
                    "Rune-bearing UTXO is no longer available in the wallet: {outpoint}"
                ))
            })?;
            for (id, value) in held {
                let parsed = id.parse::<RuneId>().map_err(|e| {
                    ZincError::WalletError(format!(
                        "Verified Rune cache contains invalid ID `{id}` on {outpoint}: {e}"
                    ))
                })?;
                let entry = input_rune_balances.entry(parsed).or_default();
                *entry = entry
                    .checked_add(*value)
                    .ok_or_else(|| ZincError::WalletError("Rune balance overflow".to_string()))?;
            }
            rune_inputs.push((*outpoint, txout));
            if input_rune_balances
                .get(&rune_id)
                .copied()
                .unwrap_or_default()
                >= amount
            {
                break;
            }
        }

        let selected_target = input_rune_balances
            .get(&rune_id)
            .copied()
            .unwrap_or_default();
        if selected_target < amount {
            if rare_sat_rune_value_blocked {
                return Err(ZincError::WalletError(
                    "Rare sats are protected and cannot be used by Rune transfer".to_string(),
                ));
            }
            return Err(ZincError::WalletError(format!(
                "Insufficient Rune balance for {canonical_id}: have {selected_target}, need {amount}"
            )));
        }
        let needs_rune_change = selected_target > amount || input_rune_balances.len() > 1;

        let rune_change_address = self.peek_taproot_address(0);
        let btc_change_address = self
            .peek_payment_address(0)
            .unwrap_or_else(|| rune_change_address.clone());
        let recipient_script = recipient.script_pubkey();
        let rune_change_script = rune_change_address.script_pubkey();
        let btc_change_script = btc_change_address.script_pubkey();
        let postage = request.postage_sats.unwrap_or(546).max(
            recipient_script
                .minimal_non_dust()
                .to_sat()
                .max(rune_change_script.minimal_non_dust().to_sat()),
        );

        let recipient_vout = if needs_rune_change { 2 } else { 0 };
        let runestone = needs_rune_change.then(|| Runestone {
            edicts: vec![Edict {
                id: rune_id,
                amount,
                output: recipient_vout,
            }],
            ..Runestone::default()
        });

        let mut base_outputs = if let Some(runestone) = &runestone {
            vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: runestone.encipher(),
                },
                TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: rune_change_script,
                },
                TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: recipient_script,
                },
            ]
        } else {
            vec![TxOut {
                value: Amount::from_sat(postage),
                script_pubkey: recipient_script,
            }]
        };

        let selected_rune_outpoints: BTreeSet<_> =
            rune_inputs.iter().map(|(outpoint, _)| *outpoint).collect();
        let mut cardinal_candidates: Vec<(bitcoin::OutPoint, TxOut)> = owned
            .into_iter()
            .filter(|(outpoint, _)| {
                !selected_rune_outpoints.contains(outpoint)
                    && !self.inscribed_utxos.contains(outpoint)
                    && !self.outpoint_runes.contains_key(outpoint)
            })
            .collect();
        cardinal_candidates.sort_by_key(|(outpoint, _)| *outpoint);

        let mut selected_inputs = rune_inputs.clone();
        let mut cardinal_inputs = Vec::new();
        let rune_input_value = rune_inputs
            .iter()
            .try_fold(0_u64, |total, (_, txout)| {
                total.checked_add(txout.value.to_sat())
            })
            .ok_or_else(|| ZincError::WalletError("Rune postage overflow".to_string()))?;
        let base_output_value = postage
            .checked_mul(if needs_rune_change { 2 } else { 1 })
            .ok_or_else(|| ZincError::WalletError("Postage overflow".to_string()))?;

        let estimate_vsize = |inputs: &[(bitcoin::OutPoint, TxOut)], outputs: &[TxOut]| -> u64 {
            let dummy_inputs = inputs
                .iter()
                .map(|(outpoint, txout)| {
                    let mut witness = Witness::new();
                    if txout.script_pubkey.is_p2tr() {
                        witness.push(vec![0_u8; 64]);
                    } else {
                        witness.push(vec![0_u8; 72]);
                        witness.push(vec![0_u8; 33]);
                    }
                    TxIn {
                        previous_output: *outpoint,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness,
                    }
                })
                .collect();
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: dummy_inputs,
                output: outputs.to_vec(),
            }
            .vsize() as u64
        };

        let (outputs, fee_sats, vsize) = loop {
            let total_input = selected_inputs.iter().try_fold(0_u64, |total, (_, txout)| {
                total.checked_add(txout.value.to_sat())
            });
            let total_input = total_input
                .ok_or_else(|| ZincError::WalletError("Input value overflow".to_string()))?;
            let cardinal_value = total_input
                .checked_sub(rune_input_value)
                .ok_or_else(|| ZincError::WalletError("Rune postage exceeds inputs".to_string()))?;
            let no_change_vsize = estimate_vsize(&selected_inputs, &base_outputs);
            let no_change_fee = fee_rate
                .fee_vb(no_change_vsize)
                .map(Amount::to_sat)
                .ok_or_else(|| ZincError::WalletError("Fee overflow".to_string()))?;

            if total_input >= base_output_value.saturating_add(no_change_fee) {
                let mut with_change = base_outputs.clone();
                with_change.push(TxOut {
                    value: Amount::ZERO,
                    script_pubkey: btc_change_script.clone(),
                });
                let with_change_vsize = estimate_vsize(&selected_inputs, &with_change);
                let with_change_fee = fee_rate
                    .fee_vb(with_change_vsize)
                    .map(Amount::to_sat)
                    .ok_or_else(|| ZincError::WalletError("Fee overflow".to_string()))?;
                let btc_change =
                    total_input.saturating_sub(base_output_value.saturating_add(with_change_fee));
                if btc_change >= btc_change_script.minimal_non_dust().to_sat()
                    && cardinal_value >= with_change_fee
                {
                    if let Some(output) = with_change.last_mut() {
                        output.value = Amount::from_sat(btc_change);
                    }
                    break (with_change, with_change_fee, with_change_vsize);
                }

                // Rune inputs precede cardinal inputs. Preserve their complete
                // sat ranges before the fee boundary, including when a small
                // remainder would otherwise be donated as additional fee.
                let actual_fee = total_input.saturating_sub(base_output_value);
                if cardinal_value >= actual_fee {
                    break (base_outputs.clone(), actual_fee, no_change_vsize);
                }
            }

            let Some(next) = cardinal_candidates.first().cloned() else {
                return Err(ZincError::WalletError(format!(
                    "Insufficient cardinal BTC for Rune postage and fees at {} sat/vB",
                    request.fee_rate_sat_vb
                )));
            };
            cardinal_candidates.remove(0);
            cardinal_inputs.push(next.clone());
            selected_inputs.push(next);
        };
        base_outputs = outputs;

        let tx_inputs = selected_inputs
            .iter()
            .map(|(outpoint, _)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_inputs,
            output: base_outputs,
        };
        if let Some(expected) = runestone {
            if Runestone::decipher(&tx) != Some(Artifact::Runestone(expected)) {
                return Err(ZincError::WalletError(
                    "Constructed runestone failed canonical round-trip verification".to_string(),
                ));
            }
        }

        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| {
            ZincError::WalletError(format!("Failed to build Rune transfer PSBT: {e}"))
        })?;
        for (index, (_, txout)) in selected_inputs.iter().enumerate() {
            psbt.inputs[index].witness_utxo = Some(txout.clone());
        }

        let intent = RuneTransferIntent {
            rune_id: canonical_id,
            amount: amount.to_string(),
            recipient: recipient.to_string(),
            recipient_vout,
        };
        self.validate_rune_transfer_psbt(&psbt, &intent)
            .map_err(ZincError::WalletError)?;
        let analysis = self
            .analyze_validated_rune_transfer_psbt(&psbt, &intent)
            .map_err(ZincError::WalletError)?;

        Ok(RuneTransferResult {
            psbt: Self::encode_psbt_base64(&psbt),
            fee_sats,
            vsize,
            postage_sats: postage,
            rune_input_outpoints: rune_inputs
                .iter()
                .map(|(outpoint, _)| outpoint.to_string())
                .collect(),
            cardinal_input_outpoints: cardinal_inputs
                .iter()
                .map(|(outpoint, _)| outpoint.to_string())
                .collect(),
            intent,
            rune_change_vout: needs_rune_change.then_some(1),
            analysis,
        })
    }

    /// Return Shield analysis normalized for an already-proven internal Rune
    /// intent. This only suppresses the two generic default-transfer warnings
    /// generated by the exact-send shape used by ord.
    pub fn analyze_validated_rune_transfer_psbt(
        &self,
        psbt: &Psbt,
        intent: &RuneTransferIntent,
    ) -> Result<crate::ordinals::shield::AnalysisResult, String> {
        self.validate_rune_transfer_psbt(psbt, intent)?;
        let analysis_json = self.analyze_psbt(&Self::encode_psbt_base64(psbt))?;
        let mut analysis: crate::ordinals::shield::AnalysisResult =
            serde_json::from_str(&analysis_json)
                .map_err(|e| format!("Failed to decode Rune Shield analysis: {e}"))?;
        let is_exact_default_transfer = analysis
            .rune_actions
            .as_ref()
            .is_some_and(|actions| actions.default_transfer_without_runestone);
        if is_exact_default_transfer {
            // Exact intent validation above already checked allocation and
            // rejects burns, cenotaphs, minting and etching. Retire only the
            // two generic default-transfer causes, never other typed risks.
            analysis.findings.retain(|finding| {
                !matches!(
                    finding.code,
                    crate::review_facts::FindingCode::RuneDefaultTransfer
                        | crate::review_facts::FindingCode::RuneDefaultExternal
                )
            });
            analysis.warnings.retain(|warning| {
                !warning.contains("transaction has no runestone")
                    && !warning.contains("default-transfer to an output that does not belong")
            });
            analysis.warning_level = crate::ordinals::shield::WarningLevel::Safe;
        }
        Ok(analysis)
    }

    /// Re-run the full Rune allocation simulation and enforce the exact
    /// transfer contract. This is used both after construction and immediately
    /// before signing, so a mutated PSBT cannot redirect or burn Rune change.
    pub fn validate_rune_transfer_psbt(
        &self,
        psbt: &Psbt,
        intent: &RuneTransferIntent,
    ) -> Result<(), String> {
        use bitcoin::ScriptBuf;
        use ordinals::RuneId;
        use std::collections::BTreeMap;

        let rune_id = intent
            .rune_id
            .parse::<RuneId>()
            .map_err(|e| format!("Invalid Rune intent ID: {e}"))?
            .to_string();
        let requested = intent
            .amount
            .parse::<u128>()
            .map_err(|e| format!("Invalid Rune intent amount: {e}"))?;
        if requested == 0 {
            return Err("Rune transfer amount must be greater than zero".to_string());
        }
        let recipient = Address::from_str(&intent.recipient)
            .map_err(|e| format!("Invalid Rune intent recipient: {e}"))?
            .require_network(self.vault_wallet.network())
            .map_err(|e| format!("Rune intent recipient network mismatch: {e}"))?;
        let recipient_index = usize::try_from(intent.recipient_vout)
            .map_err(|_| "Rune recipient output index is invalid".to_string())?;
        let recipient_output = psbt
            .unsigned_tx
            .output
            .get(recipient_index)
            .ok_or_else(|| "Rune recipient output is missing".to_string())?;
        if recipient_output.script_pubkey != recipient.script_pubkey() {
            return Err("Rune recipient output does not match the approved address".to_string());
        }

        let analysis_json = self.analyze_psbt(&Self::encode_psbt_base64(psbt))?;
        let analysis: crate::ordinals::shield::AnalysisResult =
            serde_json::from_str(&analysis_json)
                .map_err(|e| format!("Failed to decode Rune Shield analysis: {e}"))?;
        if !analysis.inscriptions_burned.is_empty()
            || analysis
                .inputs
                .iter()
                .any(|input| !input.inscriptions.is_empty())
        {
            return Err(
                "Rune transfers cannot spend inscription-bearing inputs or burn inscriptions"
                    .to_string(),
            );
        }
        // Independently check actual input order and values at the signing
        // boundary. An input reorder can put Rune postage into the fee tail
        // even when aggregate cardinal value is greater than the fee.
        let output_value = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| "Rune output value overflow".to_string())?;
        let mut input_end = 0_u64;
        for input in &analysis.inputs {
            input_end = input_end
                .checked_add(input.value)
                .ok_or_else(|| "Rune input value overflow".to_string())?;
            if !input.runes.is_empty() && input_end > output_value {
                return Err("Rune postage cannot fund transaction fees".to_string());
            }
        }
        let actions = analysis
            .rune_actions
            .as_ref()
            .ok_or_else(|| "Rune transfer has no verifiable Rune allocation".to_string())?;
        if actions.is_cenotaph {
            return Err("Rune transfer is a cenotaph and would burn its inputs".to_string());
        }
        if !actions.burned.is_empty() {
            return Err("Rune transfer would burn Rune balances".to_string());
        }
        if actions.etching.is_some() || actions.mint.is_some() {
            return Err("Rune transfer unexpectedly contains an etching or mint".to_string());
        }
        if actions.has_runestone && actions.edict_count != 1 {
            return Err("Rune transfer must contain exactly one transfer edict".to_string());
        }

        let mut input_totals: BTreeMap<String, u128> = BTreeMap::new();
        for input in &analysis.inputs {
            for rune in &input.runes {
                let amount = rune
                    .amount
                    .parse::<u128>()
                    .map_err(|e| format!("Invalid analyzed Rune input amount: {e}"))?;
                *input_totals.entry(rune.rune_id.clone()).or_default() = input_totals
                    .get(&rune.rune_id)
                    .copied()
                    .unwrap_or_default()
                    .checked_add(amount)
                    .ok_or_else(|| "Analyzed Rune input amount overflow".to_string())?;
            }
        }
        if input_totals.get(&rune_id).copied().unwrap_or_default() < requested {
            return Err("Rune inputs do not cover the approved amount".to_string());
        }

        let is_mine = |script: &ScriptBuf| {
            self.vault_wallet.is_mine(script.clone())
                || self
                    .payment_wallet
                    .as_ref()
                    .is_some_and(|wallet| wallet.is_mine(script.clone()))
        };
        let mut output_totals: BTreeMap<String, u128> = BTreeMap::new();
        let mut recipient_amount = 0_u128;
        for output in &analysis.outputs {
            let output_index = usize::try_from(output.vout)
                .map_err(|_| "Analyzed Rune output index is invalid".to_string())?;
            let txout = psbt
                .unsigned_tx
                .output
                .get(output_index)
                .ok_or_else(|| "Analyzed Rune output is missing".to_string())?;
            for rune in &output.runes {
                let amount = rune
                    .amount
                    .parse::<u128>()
                    .map_err(|e| format!("Invalid analyzed Rune output amount: {e}"))?;
                *output_totals.entry(rune.rune_id.clone()).or_default() = output_totals
                    .get(&rune.rune_id)
                    .copied()
                    .unwrap_or_default()
                    .checked_add(amount)
                    .ok_or_else(|| "Analyzed Rune output amount overflow".to_string())?;

                if output_index == recipient_index {
                    if rune.rune_id != rune_id {
                        return Err(
                            "Rune recipient output would receive an unapproved Rune".to_string()
                        );
                    }
                    recipient_amount = recipient_amount
                        .checked_add(amount)
                        .ok_or_else(|| "Rune recipient amount overflow".to_string())?;
                } else if !is_mine(&txout.script_pubkey) {
                    return Err(
                        "Rune change would be sent to an output not owned by this wallet"
                            .to_string(),
                    );
                }
            }
        }
        if recipient_amount != requested {
            return Err(format!(
                "Rune recipient amount mismatch: approved {requested}, transaction sends {recipient_amount}"
            ));
        }
        if input_totals != output_totals {
            return Err("Rune inputs and outputs do not balance exactly".to_string());
        }

        Ok(())
    }

    /// Create an unsigned PSBT for sending BTC.
    pub fn create_psbt_tx(&mut self, request: &CreatePsbtRequest) -> Result<Psbt, ZincError> {
        self.create_psbt_tx_with_policy(request, KeychainKind::External, None)
    }

    fn create_psbt_tx_with_policy(
        &mut self,
        request: &CreatePsbtRequest,
        change_keychain: KeychainKind,
        input_sequence: Option<Sequence>,
    ) -> Result<Psbt, ZincError> {
        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }

        let active_receive_index = self.active_receive_index();
        let unavailable = self.unavailable_outpoints();
        let wallet = if self.scheme == AddressScheme::Dual {
            self.payment_wallet.as_mut().ok_or_else(|| {
                ZincError::WalletError("Payment wallet not initialized".to_string())
            })?
        } else {
            &mut self.vault_wallet
        };

        let recipient = request
            .recipient
            .clone()
            .require_network(wallet.network())
            .map_err(|e| ZincError::ConfigError(format!("Network mismatch: {e}")))?;

        let change_script = wallet
            .peek_address(change_keychain, active_receive_index)
            .script_pubkey();

        let mut builder = wallet.build_tx();
        if let Some(sequence) = input_sequence {
            builder.set_exact_sequence(sequence);
        }
        builder.unspendable(unavailable);

        builder
            .add_recipient(recipient.script_pubkey(), request.amount)
            .fee_rate(request.fee_rate)
            .drain_to(change_script);

        builder
            .finish()
            .map_err(|e| ZincError::WalletError(format!("Failed to build tx: {e}")))
    }

    /// Create an unsigned PSBT for sending BTC and encode it as base64.
    pub fn create_psbt_base64(&mut self, request: &CreatePsbtRequest) -> Result<String, ZincError> {
        let psbt = self.create_psbt_tx(request)?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Create an ordinary Bitcoin transfer together with the exact intent that
    /// must be revalidated immediately before signing.
    pub fn create_bitcoin_transfer(
        &mut self,
        request: &CreatePsbtRequest,
    ) -> Result<BitcoinTransferResult, ZincError> {
        let psbt = self.create_psbt_tx(request)?;
        self.bitcoin_transfer_result(request, psbt)
    }

    /// Create an ordinary Bitcoin transfer for Companion signing.
    ///
    /// Companion review independently proves every non-recipient output from
    /// the account's internal descriptor. Keeping this construction policy at
    /// the wallet boundary prevents a normal external-branch drain output from
    /// becoming an unreviewable request on the phone.
    pub fn create_companion_bitcoin_transfer(
        &mut self,
        request: &CreatePsbtRequest,
    ) -> Result<BitcoinTransferResult, ZincError> {
        let psbt = self.create_psbt_tx_with_policy(request, KeychainKind::Internal, None)?;
        let psbt = Self::minimal_companion_psbt(psbt)?;
        self.bitcoin_transfer_result(request, psbt)
    }

    /// Validate and minimize a first-party constructed transaction for the
    /// Companion wire boundary.
    ///
    /// Only UTXO facts required for independent phone validation survive. Key
    /// origins and signer hints are intentionally removed and reconstructed by
    /// the phone after it has accepted the exact typed intent.
    pub fn prepare_companion_constructed_transaction_psbt(
        &self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
    ) -> Result<String, ZincError> {
        use base64::Engine;

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| ZincError::WalletError(format!("Invalid PSBT base64: {error}")))?;
        let psbt = Psbt::deserialize(&bytes)
            .map_err(|error| ZincError::WalletError(format!("Invalid PSBT: {error}")))?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(ZincError::WalletError)?;
        Self::minimal_companion_psbt(psbt).map(|minimal| Self::encode_psbt_base64(&minimal))
    }

    /// Validate and minimize a first-party Rune transfer for the Companion
    /// wire boundary while retaining only its required previous-output facts.
    pub fn prepare_companion_rune_transfer_psbt(
        &self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
    ) -> Result<String, ZincError> {
        use base64::Engine;

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| ZincError::WalletError(format!("Invalid PSBT base64: {error}")))?;
        let psbt = Psbt::deserialize(&bytes)
            .map_err(|error| ZincError::WalletError(format!("Invalid PSBT: {error}")))?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(ZincError::WalletError)?;
        Self::minimal_companion_psbt(psbt).map(|minimal| Self::encode_psbt_base64(&minimal))
    }

    /// Reduce an engine-built PSBT to the facts a Companion phone must verify.
    ///
    /// BDK normally includes key origins and Taproot internal keys so the same
    /// process can sign the PSBT later. Those hints are neither needed nor
    /// trusted across the Companion boundary: the phone reconstructs them from
    /// its own seed-backed descriptors only after semantic review and user
    /// presence. Rebuilding the maps from an allowlist also keeps future BDK
    /// metadata additions from silently expanding the wire protocol.
    fn minimal_companion_psbt(psbt: Psbt) -> Result<Psbt, ZincError> {
        let unsigned_tx = psbt.unsigned_tx.clone();
        let mut minimal = Psbt::from_unsigned_tx(unsigned_tx).map_err(|error| {
            ZincError::WalletError(format!("Failed to minimize Companion PSBT: {error}"))
        })?;
        for (source, target) in psbt.inputs.iter().zip(&mut minimal.inputs) {
            target.witness_utxo.clone_from(&source.witness_utxo);
            target.non_witness_utxo.clone_from(&source.non_witness_utxo);
        }
        Ok(minimal)
    }

    fn bitcoin_transfer_result(
        &self,
        request: &CreatePsbtRequest,
        psbt: Psbt,
    ) -> Result<BitcoinTransferResult, ZincError> {
        let recipient = request
            .recipient
            .clone()
            .require_network(self.vault_wallet.network())
            .map_err(|error| ZincError::ConfigError(format!("Network mismatch: {error}")))?;
        let recipient_vout = psbt
            .unsigned_tx
            .output
            .iter()
            .position(|output| {
                output.script_pubkey == recipient.script_pubkey() && output.value == request.amount
            })
            .ok_or_else(|| {
                ZincError::WalletError(
                    "Constructed transaction is missing its requested recipient output".to_string(),
                )
            })?;
        let recipient_vout = u32::try_from(recipient_vout).map_err(|_| {
            ZincError::WalletError("Recipient output index exceeds u32".to_string())
        })?;
        let fee_sats = Self::exact_psbt_fee_sats(&psbt).map_err(ZincError::WalletError)?;
        let intent = BitcoinTransferIntent {
            recipient: recipient.to_string(),
            amount_sats: request.amount.to_sat(),
            recipient_vout,
            input_outpoints: psbt
                .unsigned_tx
                .input
                .iter()
                .map(|input| input.previous_output.to_string())
                .collect(),
            fee_sats,
        };
        self.validate_bitcoin_transfer_psbt(&psbt, &intent)
            .map_err(ZincError::WalletError)?;
        Ok(BitcoinTransferResult {
            psbt: Self::encode_psbt_base64(&psbt),
            intent,
        })
    }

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

    /// Build an ord-compatible buyer offer PSBT without signing it, so it can
    /// be reviewed and approved before any signature exists.
    pub fn build_offer_psbt(
        &mut self,
        request: &crate::offer_create::CreateOfferRequest,
    ) -> Result<crate::offer_create::OfferBuildResultV1, ZincError> {
        crate::offer_create::build_offer_psbt(self, request)
    }

    /// Create an ord-compatible buyer offer PSBT and envelope.
    pub fn create_offer(
        &mut self,
        request: &crate::offer_create::CreateOfferRequest,
    ) -> Result<crate::offer_create::OfferCreateResultV1, ZincError> {
        crate::offer_create::create_offer(self, request)
    }

    /// Create a buyer-funded listing purchase PSBT and sign buyer inputs.
    pub fn create_listing_purchase(
        &mut self,
        request: &crate::listing::CreateListingPurchaseRequest,
    ) -> Result<crate::listing::CreateListingPurchaseResultV1, ZincError> {
        crate::listing::create_listing_purchase(self, request)
    }

    pub(crate) fn encode_psbt_base64(psbt: &Psbt) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
    }

    /// Resolve the prevout a PSBT input spends, from either UTXO field.
    fn declared_prevout(psbt: &Psbt, index: usize) -> Option<&bitcoin::TxOut> {
        if let Some(txout) = psbt.inputs[index].witness_utxo.as_ref() {
            return Some(txout);
        }
        let vout = psbt.unsigned_tx.input[index].previous_output.vout as usize;
        psbt.inputs[index]
            .non_witness_utxo
            .as_ref()
            .and_then(|prev| prev.output.get(vout))
    }

    /// Resolve ownership independently of the synchronized UTXO set. BDK can
    /// sign a newly received output (including an unrevealed address supplied
    /// with key origins) before that outpoint has appeared in our asset snapshot.
    /// Also recognize descriptor keys used in caller-supplied scripts/taptrees:
    /// BDK signs those keys even when the complete script differs from ours.
    /// Empty-origin inscription reveals use the separately validated reveal
    /// signer below; they must remain usable before their commit is broadcast.
    fn owns_psbt_prevout(&self, psbt: &Psbt, index: usize) -> bool {
        use bdk_wallet::miniscript::ForEachKey;
        let Some(prevout) = Self::declared_prevout(psbt, index) else {
            return false;
        };
        let input = &psbt.inputs[index];
        let mut indices = std::collections::BTreeSet::from([0]);
        for (_, path) in input
            .bip32_derivation
            .values()
            .chain(input.tap_key_origins.values().map(|(_, origin)| origin))
        {
            if let Some(bitcoin::bip32::ChildNumber::Normal { index }) = path.as_ref().last() {
                indices.insert(*index);
            }
        }
        std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .any(|wallet| {
                wallet.is_mine(prevout.script_pubkey.clone())
                    || [KeychainKind::External, KeychainKind::Internal]
                        .iter()
                        .any(|keychain| {
                            indices.iter().any(|index| {
                                wallet
                                    .public_descriptor(*keychain)
                                    .at_derivation_index(*index)
                                    .ok()
                                    .and_then(|descriptor| {
                                        descriptor.derived_descriptor(wallet.secp_ctx()).ok()
                                    })
                                    .is_some_and(|descriptor| {
                                        descriptor.script_pubkey() == prevout.script_pubkey
                                            || descriptor.for_any_key(|key| {
                                                input.bip32_derivation.contains_key(&key.inner)
                                                    || input
                                                        .tap_key_origins
                                                        .get(&key.inner.x_only_public_key().0)
                                                        .is_some_and(|(_, origin)| {
                                                            // A zero fingerprint is caller controlled. Only a
                                                            // committed inscription envelope gets the existing
                                                            // unbroadcast-reveal exception, never an arbitrary
                                                            // owned-key taptree using that marker.
                                                            *origin.0.as_bytes() != [0; 4]
                                                            || !Self::is_committed_reveal_for_key(
                                                                input, &prevout.script_pubkey,
                                                                key.inner.x_only_public_key().0,
                                                            )
                                                        })
                                            })
                                    })
                            })
                        })
            })
    }

    fn is_committed_reveal_for_key(
        input: &bitcoin::psbt::Input,
        script_pubkey: &bitcoin::ScriptBuf,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        let Some(output_key) = Self::p2tr_output_key(script_pubkey) else {
            return false;
        };
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        input
            .tap_scripts
            .iter()
            .any(|(control, (script, version))| {
                control.leaf_version == *version
                    && Self::tapscript_pushes_x_only_key(script, key)
                    && Self::tapscript_has_ord_envelope(script)
                    && control.verify_taproot_commitment(&secp, output_key, script)
            })
    }

    fn exact_psbt_fee_sats(psbt: &Psbt) -> Result<u64, String> {
        let total_input_sats = (0..psbt.inputs.len()).try_fold(0_u64, |total, index| {
            let value = Self::declared_prevout(psbt, index)
                .ok_or_else(|| format!("Input #{index} is missing prevout value metadata"))?
                .value
                .to_sat();
            total
                .checked_add(value)
                .ok_or_else(|| "Total PSBT input value overflows u64".to_string())
        })?;
        let total_output_sats =
            psbt.unsigned_tx
                .output
                .iter()
                .try_fold(0_u64, |total, output| {
                    total
                        .checked_add(output.value.to_sat())
                        .ok_or_else(|| "Total PSBT output value overflows u64".to_string())
                })?;
        total_input_sats
            .checked_sub(total_output_sats)
            .ok_or_else(|| {
                format!("PSBT outputs exceed inputs: {total_output_sats} > {total_input_sats} sats")
            })
    }

    /// Fill missing prevout metadata from the wallet's own UTXO set, and refuse
    /// any PSBT that describes a UTXO we own differently to how we know it.
    ///
    /// SECURITY: the enrichment pass used to backfill only when BOTH UTXO
    /// fields were absent, so a PSBT that declared a `witness_utxo` we could
    /// have corroborated was never checked against it — the wallet held the
    /// true `TxOut` in hand and never compared. A declared value higher than
    /// the real one is the fee-inflation attack: the surplus is burned to
    /// miners. Any mismatch on an outpoint we own is now a hard refusal,
    /// regardless of how the input is later signed.
    pub(crate) fn enrich_and_validate_prevouts(&self, psbt: &mut Psbt) -> Result<(), String> {
        use std::collections::HashMap;
        let mut known_utxos: HashMap<bitcoin::OutPoint, bitcoin::TxOut> = HashMap::new();

        let collect_utxos = |w: &Wallet, map: &mut HashMap<bitcoin::OutPoint, bitcoin::TxOut>| {
            for utxo in self.current_unspent(w) {
                map.insert(utxo.outpoint, utxo.txout);
            }
        };

        collect_utxos(&self.vault_wallet, &mut known_utxos);
        if let Some(w) = &self.payment_wallet {
            collect_utxos(w, &mut known_utxos);
        }

        known_utxos.extend(self.cancellation_txouts().cloned());

        let mut purchase_prevouts = self.authenticated_purchase_prevouts(psbt);
        purchase_prevouts.extend(self.authenticated_generic_prevouts(psbt));
        for i in 0..psbt.inputs.len() {
            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            if psbt.inputs[i].non_witness_utxo.is_none() {
                psbt.inputs[i].non_witness_utxo = purchase_prevouts.get(&outpoint.txid).cloned();
            }
            // A full previous transaction is proof only after it is bound to
            // this outpoint. Check foreign, finalized and unselected inputs too:
            // their values still determine fees and every later ordinal offset.
            if let Some(previous) = psbt.inputs[i].non_witness_utxo.as_ref() {
                let Some(proven) = previous
                    .output
                    .get(outpoint.vout as usize)
                    .filter(|_| previous.compute_txid() == outpoint.txid)
                else {
                    return Err(format!(
                        "Security Violation: Input #{i} previous transaction does not match its outpoint"
                    ));
                };
                if psbt.inputs[i]
                    .witness_utxo
                    .as_ref()
                    .is_some_and(|declared| declared != proven)
                {
                    return Err(format!(
                        "Security Violation: Input #{i} witness value or script differs from its previous transaction"
                    ));
                }
                if psbt.inputs[i].witness_utxo.is_none() {
                    psbt.inputs[i].witness_utxo = Some(proven.clone());
                }
            }
            let Some(ours) = known_utxos.get(&outpoint) else {
                continue;
            };

            if let Some(declared) = psbt.inputs[i].witness_utxo.as_ref() {
                if declared != ours {
                    return Err(format!(
                        "Security Violation: Input #{i} declares a different value or script for \
                         an output this wallet owns (declared {} sats, wallet has {} sats)",
                        declared.value.to_sat(),
                        ours.value.to_sat()
                    ));
                }
            } else {
                psbt.inputs[i].witness_utxo = Some(ours.clone());
            }

            if let Some(prev_tx) = psbt.inputs[i].non_witness_utxo.as_ref() {
                let vout = outpoint.vout as usize;
                let matches = prev_tx.compute_txid() == outpoint.txid
                    && prev_tx.output.get(vout).is_some_and(|txout| txout == ours);
                if !matches {
                    return Err(format!(
                        "Security Violation: Input #{i} non_witness_utxo does not match the \
                         output this wallet owns"
                    ));
                }
            } else if !ours.script_pubkey.is_p2tr() {
                // Legacy and segwit-v0 inputs need the full previous
                // transaction so the declared amount can be proven rather
                // than trusted. Supply it from our own chain data.
                let from_wallet = self
                    .vault_wallet
                    .get_tx(outpoint.txid)
                    .or_else(|| {
                        self.payment_wallet
                            .as_ref()
                            .and_then(|w| w.get_tx(outpoint.txid))
                    })
                    .map(|tx| tx.tx_node.tx.as_ref().clone());
                if let Some(prev_tx) = from_wallet {
                    psbt.inputs[i].non_witness_utxo = Some(prev_tx);
                }
            }
        }

        Ok(())
    }

    /// ECDSA signatures do not commit to other inputs' amounts. Therefore a
    /// selected non-Taproot wallet signer needs authenticated values for the
    /// entire transaction, even for foreign Taproot or already-finalized inputs.
    /// Call only after enrichment has checked every supplied previous transaction.
    fn require_authenticated_prevouts_for_non_taproot(
        &self,
        psbt: &Psbt,
        input_scope: Option<&[usize]>,
    ) -> Result<(), String> {
        let signs_non_taproot = psbt.inputs.iter().enumerate().any(|(index, input)| {
            input_scope.is_none_or(|scope| scope.contains(&index))
                && input.final_script_witness.is_none()
                && input.final_script_sig.is_none()
                && Self::declared_prevout(psbt, index)
                    .is_some_and(|prevout| !prevout.script_pubkey.is_p2tr())
                && self.owns_psbt_prevout(psbt, index)
        });
        if !signs_non_taproot {
            return Ok(());
        }

        let mut known_outpoints = std::collections::HashSet::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            known_outpoints.extend(self.current_unspent(wallet).map(|utxo| utxo.outpoint));
        }
        known_outpoints.extend(self.cancellation_txouts().map(|(outpoint, _)| *outpoint));
        for (index, input) in psbt.inputs.iter().enumerate() {
            if input.non_witness_utxo.is_none()
                && !known_outpoints.contains(&psbt.unsigned_tx.input[index].previous_output)
            {
                return Err(format!(
                    "Security Violation: Input #{index} needs its previous transaction to verify fees and asset flow for non-taproot signing"
                ));
            }
        }
        Ok(())
    }

    /// Defense-in-depth for every signing boundary: a known rare sat may move
    /// only into a real output, never into the miner-fee tail.
    fn audit_rare_sat_flow(&self, psbt: &Psbt) -> Result<(), String> {
        let total_output = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| "Security Violation: output values overflow".to_string())?;
        let mut input_base = 0u64;
        for (index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let value = Self::declared_prevout(psbt, index)
                .ok_or_else(|| {
                    format!("Security Violation: Input #{index} has no verifiable value")
                })?
                .value
                .to_sat();
            if let Some(summary) = self.signing_rare_sats().find_map(|(outpoint, summary)| {
                (*outpoint == txin.previous_output).then_some(summary)
            }) {
                for sat in &summary.sats {
                    if sat.offset >= value {
                        return Err(
                            "Security Violation: cached rare-sat offset exceeds its input"
                                .to_string(),
                        );
                    }
                    let absolute = input_base.checked_add(sat.offset).ok_or_else(|| {
                        "Security Violation: rare-sat offset overflow".to_string()
                    })?;
                    if absolute >= total_output {
                        return Err(
                            "Security Violation: transaction would pay a protected rare sat to miner fees"
                                .to_string(),
                        );
                    }
                }
            }
            input_base = input_base
                .checked_add(value)
                .ok_or_else(|| "Security Violation: input values overflow".to_string())?;
        }
        Ok(())
    }

    /// Refuse to sign a non-taproot input whose declared amount cannot be
    /// proven from the full previous transaction.
    ///
    /// The legacy P2PKH sighash does not commit to the input amount (and this
    /// wallet supports `pkh(...)` descriptors), so a falsified `witness_utxo`
    /// value produces a signature that is valid on chain while the difference
    /// between the declared and real amount is burned to miners. Only
    /// `non_witness_utxo` proves the amount. Taproot is exempt: BIP341 commits
    /// to every prevout amount and scriptPubKey, so a lie there simply yields
    /// an invalid signature.
    fn require_prevout_proof_for_non_taproot(&self, psbt: &Psbt) -> Result<(), String> {
        for i in 0..psbt.inputs.len() {
            let input = &psbt.inputs[i];
            if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
                continue; // Already finalized, nothing left to sign.
            }
            if input.non_witness_utxo.is_some() {
                continue; // Amount is proven.
            }
            let Some(prevout) = Self::declared_prevout(psbt, i) else {
                continue; // Missing metadata is handled by the shield/scope checks.
            };
            if prevout.script_pubkey.is_p2tr() {
                continue;
            }
            // Only our own inputs can cost us money here; a foreign input we
            // cannot sign is not our problem, and rejecting it would break
            // legitimate multi-party PSBTs.
            let is_ours = self.owns_psbt_prevout(psbt, i);
            if !is_ours {
                continue;
            }
            return Err(format!(
                "Security Violation: Input #{i} is a non-taproot output of this wallet but the \
                 PSBT does not include its previous transaction, so the declared amount cannot \
                 be verified"
            ));
        }
        Ok(())
    }

    pub(crate) fn analyze_psbt_with_wallet_context(
        &self,
        psbt: &Psbt,
    ) -> Result<crate::ordinals::shield::AnalysisResult, String> {
        use crate::ordinals::shield::{
            analyze_psbt_with_context, KnownRareSats, KnownRunes, ShieldContext,
        };
        use std::collections::HashMap;

        let mut known_inscriptions: HashMap<(bitcoin::Txid, u32), Vec<(String, u64)>> =
            HashMap::with_capacity(self.inscriptions.len());
        for inscription in self.signing_inscriptions() {
            known_inscriptions
                .entry((
                    inscription.satpoint.outpoint.txid,
                    inscription.satpoint.outpoint.vout,
                ))
                .or_default()
                .push((inscription.id.clone(), inscription.satpoint.offset));
        }
        for inscriptions in known_inscriptions.values_mut() {
            inscriptions.sort_by_key(|(_, offset)| *offset);
        }

        let mut known_runes = KnownRunes::new();
        for (outpoint, held) in self.signing_runes() {
            known_runes.insert((outpoint.txid, outpoint.vout), held.clone());
        }
        let known_rare_sats: KnownRareSats = self
            .signing_rare_sats()
            .map(|(outpoint, summary)| ((outpoint.txid, outpoint.vout), summary.sats.clone()))
            .collect();
        let mut mint_terms = HashMap::new();
        for (id, info) in &self.rune_info_cache {
            if let Some(amount) = info
                .terms_amount
                .as_ref()
                .and_then(|value| value.parse::<u128>().ok())
            {
                mint_terms.insert(id.clone(), amount);
            }
        }

        let context = ShieldContext {
            known_inscriptions: &known_inscriptions,
            known_runes: &known_runes,
            known_rare_sats: &known_rare_sats,
            // SIGHASH_DEFAULT/ALL commits our signature to the whole
            // transaction even when the caller requests selected inputs.
            input_scope: None,
            network: self.vault_wallet.network(),
            mint_terms: &mint_terms,
            assets_verified: self.asset_state_is_current(),
        };
        let mut analysis =
            analyze_psbt_with_context(psbt, &context).map_err(|error| error.to_string())?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        Ok(analysis)
    }

    fn authorize_psbt_for_signing(
        &self,
        psbt: &Psbt,
        inputs_to_sign: Option<&[usize]>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<(), String> {
        let selected = |index: usize| inputs_to_sign.is_none_or(|indices| indices.contains(&index));
        let mut wallet_outpoints = std::collections::HashSet::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            wallet_outpoints.insert(utxo.outpoint);
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                wallet_outpoints.insert(utxo.outpoint);
            }
        }

        let selected_wallet_outpoints: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .filter(|(index, input)| {
                selected(*index)
                    && (wallet_outpoints.contains(&input.previous_output)
                        || self.owns_psbt_prevout(psbt, *index))
            })
            .map(|(_, input)| input.previous_output)
            .collect();

        if !selected_wallet_outpoints.is_empty() {
            if !self.asset_state_is_current() {
                return Err(
                    "Security Violation: Asset classification is missing or stale for the current wallet state"
                        .to_string(),
                );
            }
            if let Some(outpoint) = selected_wallet_outpoints
                .iter()
                .find(|outpoint| !self.signing_input_is_classified(outpoint))
            {
                return Err(format!(
                    "Security Violation: Wallet input {outpoint} was not classified by the current Ord snapshot"
                ));
            }
        }

        if self.authorize_wallet_bounded_review(psbt, inputs_to_sign)? {
            return Ok(());
        }
        self.require_authenticated_prevouts_for_non_taproot(psbt, inputs_to_sign)?;
        let analysis = self.analyze_psbt_with_wallet_context(psbt)?;
        if !selected_wallet_outpoints.is_empty() && !analysis.sat_flow_reliable {
            return Err(
                "Security Violation: Exact fee and sat flow are unavailable for this wallet spend"
                    .to_string(),
            );
        }
        if analysis.sat_flow_reliable && analysis.fee_sats > ABSURD_FEE_SATS {
            let exceeds_ceiling =
                if let Some(vsize) = crate::ordinals::shield::estimate_signed_vsize(psbt) {
                    let absurd_rate_fee = ABSURD_FEE_RATE_SAT_VB.saturating_mul(vsize);
                    analysis.fee_sats > absurd_rate_fee
                } else {
                    analysis.fee_sats > ABSURD_UNESTIMATED_FEE_SATS
                };
            if exceeds_ceiling {
                return Err(crate::review_facts::blocked(
                    "fee_policy_exceeded",
                    None,
                    false,
                ));
            }
        }
        if !analysis.inscriptions_burned.is_empty() {
            return Err(crate::review_facts::blocked(
                "inscription_burn",
                None,
                false,
            ));
        }

        let spends_protected_input = psbt.unsigned_tx.input.iter().any(|input| {
            self.inscribed_utxos.contains(&input.previous_output)
                || self
                    .signing_runes()
                    .any(|(outpoint, _)| *outpoint == input.previous_output)
                || self.cancellation_assets().is_some_and(|assets| {
                    assets.protected_outpoints.contains(&input.previous_output)
                })
        });
        if spends_protected_input && !analysis.sat_flow_reliable {
            return Err(
                "Security Violation: Sat flow is incomplete for a protected wallet input"
                    .to_string(),
            );
        }

        // Apply the same postage boundary to every signer, including generic
        // requests and cancellation of inputs no longer listed as unspent.
        // Having enough cardinal value in aggregate is insufficient: input
        // order determines which sat ranges enter the miner-fee tail.
        let output_value = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or("Rune output value overflow")?;
        let mut input_end = 0_u64;
        for input in &analysis.inputs {
            input_end = input_end
                .checked_add(input.value)
                .ok_or("Rune input value overflow")?;
            if !input.runes.is_empty() && input_end > output_value {
                return Err("Security Violation: Rune postage cannot fund transaction fees".into());
            }
        }

        if let Some(actions) = &analysis.rune_actions {
            if actions.is_cenotaph || !actions.burned.is_empty() {
                return Err(
                    "Security Violation: Transaction would burn runes or create a cenotaph"
                        .to_string(),
                );
            }
            if actions.default_transfer_without_runestone && !allow_validated_rune_default_transfer
            {
                let default_target_is_mine = psbt
                    .unsigned_tx
                    .output
                    .iter()
                    .find(|output| !output.script_pubkey.is_op_return())
                    .is_some_and(|output| self.owns_output_script(&output.script_pubkey));
                if !default_target_is_mine {
                    return Err(
                        "Security Violation: Runes would default-transfer to a non-wallet output"
                            .to_string(),
                    );
                }
            }
        }

        Ok(())
    }

    /// Sign a PSBT using the wallet's internal keys.
    /// Returns the signed PSBT as base64.
    #[allow(deprecated)]
    pub fn sign_psbt(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Resolve the input scope before attaching any private signer. A supplied
    /// index never grants ownership, and an empty selection is not signing.
    pub(crate) fn selected_signing_inputs(
        &self,
        psbt: &Psbt,
        options: Option<&SignOptions>,
    ) -> Result<Vec<usize>, String> {
        let requested = options.and_then(|options| options.sign_inputs.as_ref());
        let indices = requested.cloned().unwrap_or_else(|| {
            (0..psbt.inputs.len())
                .filter(|index| {
                    let input = &psbt.inputs[*index];
                    input.final_script_sig.is_none()
                        && input.final_script_witness.is_none()
                        && (self.owns_psbt_prevout(psbt, *index)
                            || self.is_active_reveal_input(psbt, *index))
                })
                .collect()
        });
        if indices.is_empty() {
            return Err("Security Violation: No wallet signing operations selected".into());
        }
        let mut seen = std::collections::HashSet::new();
        for &index in &indices {
            let input = psbt.inputs.get(index).ok_or_else(|| {
                format!("Security Violation: sign_inputs index {index} is out of bounds")
            })?;
            if !seen.insert(index) {
                return Err(format!(
                    "Security Violation: sign_inputs index {index} is duplicated"
                ));
            }
            if Self::declared_prevout(psbt, index).is_none() {
                return Err(format!(
                    "Security Violation: Requested input #{index} is missing UTXO metadata"
                ));
            }
            if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
                return Err(format!(
                    "Security Violation: Requested input #{index} is already finalized"
                ));
            }
            if !self.owns_psbt_prevout(psbt, index) && !self.is_active_reveal_input(psbt, index) {
                return Err(format!(
                    "Security Violation: Requested input #{index} is not owned by this wallet"
                ));
            }
        }
        if let Some(constraints) = options.and_then(|options| options.signing_addresses.as_ref()) {
            if constraints.len() != indices.len() {
                return Err(
                    "Security Violation: Signing addresses must cover the selected inputs".into(),
                );
            }
            let mut constrained = std::collections::HashSet::new();
            for constraint in constraints {
                let index = constraint.input_index;
                if !seen.contains(&index) || !constrained.insert(index) {
                    return Err(
                        "Security Violation: Invalid or duplicate signing address scope".into(),
                    );
                }
                let address = Address::<NetworkUnchecked>::from_str(&constraint.address)
                    .map_err(|_| {
                        format!("Security Violation: Invalid signing address for input #{index}")
                    })?
                    .require_network(self.network())
                    .map_err(|_| {
                        format!("Security Violation: Invalid signing address for input #{index}")
                    })?;
                let prevout = Self::declared_prevout(psbt, index)
                    .ok_or("Security Violation: Signing address has no prevout")?;
                if address.script_pubkey() != prevout.script_pubkey {
                    return Err(format!(
                        "Security Violation: Signing address does not match input #{index}"
                    ));
                }
            }
        }
        Ok(indices)
    }

    fn is_active_reveal_input(&self, psbt: &Psbt, index: usize) -> bool {
        let Ok(key) = self.derive_public_key_internal(
            86,
            self.network(),
            self.active_derivation_account(),
            self.active_receive_index(),
        ) else {
            return false;
        };
        let Ok(key) = bitcoin::secp256k1::XOnlyPublicKey::from_str(&key) else {
            return false;
        };
        let input = &psbt.inputs[index];
        Self::declared_prevout(psbt, index).is_some_and(|prevout| {
            input
                .tap_key_origins
                .get(&key)
                .is_some_and(|(_, origin)| *origin.0.as_bytes() == [0; 4])
                && Self::is_committed_reveal_for_key(input, &prevout.script_pubkey, key)
        })
    }

    pub(crate) fn prepare_selected_psbt(
        &self,
        psbt_base64: &str,
        options: Option<&SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<(Psbt, Psbt, Vec<usize>), String> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let original =
            Psbt::deserialize(&bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        if original.version != 0 {
            return Err("Security Violation: Only PSBT version 0 is supported".into());
        }
        let mut psbt = original.clone();
        // All supplied proofs are authenticated, including foreign/finalized
        // records. Their amounts still determine fees and every sat destination.
        self.enrich_and_validate_prevouts(&mut psbt)?;
        let indices = self.selected_signing_inputs(&psbt, options)?;
        self.require_prevout_proof_for_non_taproot(&psbt)?;
        let input_total = (0..psbt.inputs.len())
            .try_fold(0_u64, |total, index| {
                Self::declared_prevout(&psbt, index)
                    .and_then(|prevout| total.checked_add(prevout.value.to_sat()))
                    .filter(|value| *value <= 2_100_000_000_000_000)
            })
            .ok_or("Security Violation: Missing input value or MoneyRange overflow")?;
        let output_total = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total
                    .checked_add(output.value.to_sat())
                    .filter(|value| *value <= 2_100_000_000_000_000)
            })
            .ok_or("Security Violation: Output MoneyRange overflow")?;
        if output_total > input_total {
            return Err("Security Violation: PSBT outputs exceed inputs".into());
        }

        for &index in &indices {
            let input = &mut psbt.inputs[index];
            if let Some(value) = options.and_then(|options| options.sighash) {
                let requested = bitcoin::psbt::PsbtSighashType::from_u32(u32::from(value));
                if input
                    .sighash_type
                    .is_some_and(|existing| existing != requested)
                {
                    return Err(format!(
                        "Security Violation: Conflicting sighash on input #{index}"
                    ));
                }
                input.sighash_type = Some(requested);
            }
            let value = input
                .sighash_type
                .map(bitcoin::psbt::PsbtSighashType::to_u32);
            let taproot = Self::declared_prevout(&psbt, index)
                .is_some_and(|prevout| prevout.script_pubkey.is_p2tr());
            if value.is_some_and(|value| value != 1 && !(taproot && value == 0)) {
                return Err(format!(
                    "Security Violation: Sighash type is not allowed on input #{index}"
                ));
            }
        }
        self.audit_rare_sat_flow(&psbt)?;
        self.authorize_psbt_for_signing(
            &psbt,
            Some(&indices),
            allow_validated_rune_default_transfer,
        )?;
        let enriched = self.enrich_psbt_key_origins(&Self::encode_psbt_base64(&psbt))?;
        let enriched = base64::engine::general_purpose::STANDARD
            .decode(enriched)
            .map_err(|error| format!("Invalid enrichment: {error}"))?;
        psbt =
            Psbt::deserialize(&enriched).map_err(|error| format!("Invalid enrichment: {error}"))?;
        Ok((original, psbt, indices))
    }

    /// Unlike BDK's transaction-wide signer, this calls `InputSigner` only for
    /// the approved indices. Its per-input ALL/DEFAULT guard stays enabled.
    pub(crate) fn sign_selected_with_temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        use bdk_wallet::miniscript::descriptor::DescriptorSecretKey;
        use bdk_wallet::signer::{InputSigner, SignerContext, SignerWrapper};
        let context = match branch.script {
            crate::layout::ScriptKind::Tr => SignerContext::Tap {
                is_internal_key: true,
            },
            crate::layout::ScriptKind::Wpkh | crate::layout::ScriptKind::ShWpkh => {
                SignerContext::Segwitv0
            }
            crate::layout::ScriptKind::Pkh => SignerContext::Legacy,
        };
        let (external, internal) = self.temporary_signers(wallet, branch)?;
        let options = bdk_wallet::SignOptions {
            try_finalize: false,
            ..Default::default()
        };
        for signer in [&external, &internal]
            .into_iter()
            .flat_map(SignersContainer::signers)
        {
            let secret = signer
                .descriptor_secret_key()
                .ok_or("Temporary signer key unavailable")?;
            for &index in indices {
                let result = match &secret {
                    DescriptorSecretKey::XPrv(key) => SignerWrapper::new(key.clone(), context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                    DescriptorSecretKey::MultiXPrv(key) => SignerWrapper::new(key.clone(), context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                    DescriptorSecretKey::Single(key) => SignerWrapper::new(key.key, context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                };
                result.map_err(|error| format!("Input #{index} signing failed: {error}"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn verify_selected_software_signatures(
        &self,
        psbt: &Psbt,
        index: usize,
    ) -> Result<(), String> {
        use bitcoin::secp256k1::Message;
        use bitcoin::sighash::{Prevouts, SighashCache};
        let input = &psbt.inputs[index];
        if input.tap_script_sigs.is_empty() {
            return verify_external_input_signatures(psbt, index);
        }
        let prevout = psbt.spend_utxo(index).map_err(|error| error.to_string())?;
        let output_key =
            Self::p2tr_output_key(&prevout.script_pubkey).ok_or("Invalid script-path prevout")?;
        let prevouts = (0..psbt.inputs.len())
            .map(|index| psbt.spend_utxo(index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let secp = self.vault_wallet.secp_ctx();
        for ((key, leaf), signature) in &input.tap_script_sigs {
            if !matches!(
                signature.sighash_type,
                bitcoin::TapSighashType::Default | bitcoin::TapSighashType::All
            ) || !input
                .tap_scripts
                .iter()
                .any(|(control, (script, version))| {
                    control.leaf_version == *version
                        && control.verify_taproot_commitment(secp, output_key, script)
                        && bitcoin::TapLeafHash::from_script(script, *version) == *leaf
                        && Self::tapscript_pushes_x_only_key(script, *key)
                })
            {
                return Err(
                    "Security Violation: Script signature is not bound to the selected prevout"
                        .into(),
                );
            }
            let hash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_script_spend_signature_hash(
                    index,
                    &Prevouts::All(&prevouts),
                    *leaf,
                    signature.sighash_type,
                )
                .map_err(|error| error.to_string())?;
            secp.verify_schnorr(
                &signature.signature,
                &Message::from_digest(hash.to_byte_array()),
                key,
            )
            .map_err(|_| "Security Violation: Invalid software script signature".to_string())?;
        }
        if input.tap_key_sig.is_some() || !input.partial_sigs.is_empty() {
            let mut other = psbt.clone();
            other.inputs[index].tap_script_sigs.clear();
            verify_external_input_signatures(&other, index)?;
        }
        Ok(())
    }

    pub(crate) fn finalize_selected_inputs(
        &self,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        // Finalization has no private signers. Mark every unselected record as
        // complete in this private working copy so no foreign witness is built
        // or its metadata cleaned. Only selected results are copied back.
        let mut scoped = psbt.clone();
        for (index, input) in scoped.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                input.final_script_witness = Some(bitcoin::Witness::new());
            }
        }
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            wallet
                .finalize_psbt(&mut scoped, bdk_wallet::SignOptions::default())
                .map_err(|error| format!("Finalization failed: {error}"))?;
        }
        for &index in indices {
            psbt.inputs[index] = scoped.inputs[index].clone();
        }
        Ok(())
    }

    fn sign_psbt_with_policy(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<String, String> {
        let (WalletKind::Seed { .. }, Some(layout)) = (&self.kind, self.signing_layout) else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        let (original, mut psbt, indices) = self.prepare_selected_psbt(
            psbt_base64,
            options.as_ref(),
            allow_validated_rune_default_transfer,
        )?;
        self.sign_selected_with_temporary_signers(
            &self.vault_wallet,
            layout.vault,
            &mut psbt,
            &indices,
        )?;
        if let Some(wallet) = &self.payment_wallet {
            self.sign_selected_with_temporary_signers(
                wallet,
                layout
                    .payment
                    .ok_or("Payment signer metadata unavailable")?,
                &mut psbt,
                &indices,
            )?;
        }
        self.sign_inscription_script_paths(&mut psbt, Some(&indices))?;
        for &index in &indices {
            let before = &original.inputs[index];
            let after = &psbt.inputs[index];
            if before.tap_key_sig == after.tap_key_sig
                && before.tap_script_sigs == after.tap_script_sigs
                && before.partial_sigs == after.partial_sigs
            {
                return Err(format!(
                    "Security Violation: Requested input #{index} was not signed by this wallet"
                ));
            }
            self.verify_selected_software_signatures(&psbt, index)?;
        }
        if options.as_ref().is_some_and(|options| options.finalize) {
            self.finalize_selected_inputs(&mut psbt, &indices)?;
            self.finalize_inscription_script_paths(&mut psbt, &indices)?;
        }
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                *input = original.inputs[index].clone();
            }
        }
        psbt.outputs = original.outputs;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Complete preflight for every entry before any temporary signer exists.
    pub fn preflight_psbt_batch(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<(), String> {
        self.preflight_psbt_batch_for_signer(request, false)
    }

    fn preflight_psbt_batch_for_signer(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        external: bool,
    ) -> Result<(), String> {
        request.validate()?;
        if external {
            use base64::Engine;
            for entry in &request.entries {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(&entry.psbt)
                    .map_err(|_| "Invalid PSBT base64")?;
                let psbt = Psbt::deserialize(&bytes).map_err(|_| "Invalid PSBT")?;
                if psbt.unsigned_tx.version.0 == 3 {
                    return Err("signing.external_transaction_version_unqualified".into());
                }
            }
        }
        crate::review_authority::ReviewAuthority::capture(self, external)?;
        if let Some(declared) = self.declared_sale_subrequest(request)? {
            self.require_sale_review(&declared)?;
        }
        if external && self.signature_authorization_required(request)? {
            return Err("signing.external_authorization_unqualified".into());
        }
        if self.is_syncing {
            return Err("Wallet busy preparing signing review".into());
        }
        for (index, entry) in request.entries.iter().enumerate() {
            if self.signature_authorization_plan(request, index)?.is_some() || entry.sale.is_some()
            {
                continue;
            }
            self.require_purchase_review(entry)?;
            if !self.in_batch_reveal(request, index)? {
                self.require_generic_review_if_foreign(entry)?;
            }
            let options = entry.effective_options()?;
            let (_, psbt, indices) =
                self.prepare_selected_psbt(&entry.psbt, Some(&options), false)?;
            let script_paths = self.batch_script_path_keys(&psbt, &indices, external)?;
            entry.verify_prepared_operations_with_script_paths(
                &psbt,
                &indices,
                self.network(),
                &script_paths,
            )?;
        }
        Ok(())
    }

    pub fn preflight_psbt_batch_plan(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        self.preflight_psbt_batch_plan_for_signer(request, false)
    }

    /// Resolve an exact hardware batch review without invoking any signer.
    /// A plan alone does not establish device support or authorize returned data.
    pub fn preflight_external_psbt_batch_plan(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        self.preflight_psbt_batch_plan_for_signer(request, true)
    }

    fn preflight_psbt_batch_plan_for_signer(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        external: bool,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        use crate::psbt_batch::{
            input_key_sources, PsbtBatchSigningPlanV1, PsbtEntrySigningPlanV1,
            ResolvedPsbtOperationV1,
        };
        self.preflight_psbt_batch_for_signer(request, external)?;
        if request.entries.iter().all(|entry| entry.sale.is_some())
            && self.signature_authorization_binding(request)?.is_none()
        {
            return self.sale_signing_plan(request);
        }
        let declared = self.declared_sale_subrequest(request)?;
        let declared_plan = declared
            .as_ref()
            .map(|r| self.sale_signing_plan(r))
            .transpose()?;
        let mut entries = Vec::with_capacity(request.entries.len());
        for (position, entry) in request.entries.iter().enumerate() {
            if let Some(plan) = self.signature_authorization_plan(request, position)? {
                entries.push(plan);
                continue;
            }
            if entry.sale.is_some() {
                entries.push(
                    declared_plan
                        .as_ref()
                        .and_then(|p| p.entries.iter().find(|e| e.id == entry.id))
                        .ok_or("sale.review_required")?
                        .clone(),
                );
                continue;
            }
            let options = entry.effective_options()?;
            let (_, psbt, indices) =
                self.prepare_selected_psbt(&entry.psbt, Some(&options), false)?;
            let script_paths = self.batch_script_path_inputs(&psbt, &indices, external)?;
            let mut operations = Vec::with_capacity(indices.len());
            for index in indices {
                if let Some(reveal) = script_paths.get(&index) {
                    let prevout = psbt
                        .spend_utxo(index)
                        .map_err(|_| "Missing signing prevout")?;
                    operations.push(ResolvedPsbtOperationV1 {
                        input_index: index,
                        public_key: reveal.leaf.pubkey.to_string(),
                        derivation_path: reveal.derivation_path.clone(),
                        address: bitcoin::Address::from_script(
                            &prevout.script_pubkey,
                            self.network(),
                        )
                        .map_err(|_| "Unsupported signing address")?
                        .to_string(),
                        outpoint: psbt.unsigned_tx.input[index].previous_output.to_string(),
                        value_sats: prevout.value.to_sat(),
                        kind: "p2tr-script-path".into(),
                        sighash: psbt.inputs[index]
                            .sighash_type
                            .map_or(0, |value| value.to_u32() as u8),
                        leaf_hash: Some(
                            bitcoin::taproot::TapLeafHash::from_script(
                                &reveal.leaf.script,
                                reveal.leaf.leaf_version,
                            )
                            .to_string(),
                        ),
                        // The leaf pushes the reveal key itself, untweaked.
                        key_form: Some("raw".into()),
                    });
                    continue;
                }
                let keys = input_key_sources(&psbt, index)?;
                if keys.len() != 1 {
                    return Err("Ambiguous or unsupported signing key".into());
                }
                let (public_key, derivation_path) =
                    keys.into_iter().next().ok_or("Signing key unavailable")?;
                let prevout = psbt
                    .spend_utxo(index)
                    .map_err(|_| "Missing signing prevout")?;
                let taproot = prevout.script_pubkey.is_p2tr();
                let sighash = psbt.inputs[index]
                    .sighash_type
                    .map_or(u8::from(!taproot), |value| value.to_u32() as u8);
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: index,
                    public_key,
                    derivation_path,
                    address: bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "Unsupported signing address")?
                        .to_string(),
                    outpoint: psbt.unsigned_tx.input[index].previous_output.to_string(),
                    value_sats: prevout.value.to_sat(),
                    kind: if taproot {
                        "p2tr-key-path"
                    } else {
                        "ecdsa-key"
                    }
                    .into(),
                    sighash,
                    leaf_hash: None,
                    key_form: None,
                });
            }
            let analysis = if self.in_batch_reveal(request, position)? {
                // The reveal's only foreign inputs are outputs of a plain
                // commit in this same batch, so the wallet's own classification
                // of that commit's coins is the complete review: no backend
                // can see a commit that has not been broadcast.
                let mut analysis = self.analyze_psbt_with_wallet_context(&psbt)?;
                crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
                analysis
            } else {
                self.review_analysis_for_entry(entry, &psbt)?
            };
            let review_facts = crate::review_facts::derive_review_facts(
                &psbt,
                &analysis,
                &operations,
                |script| self.owns_output_script(script),
                false,
            );
            entries.push(PsbtEntrySigningPlanV1 {
                review_facts,
                id: entry.id.clone(),
                unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
                input_count: psbt.inputs.len(),
                operations,
                finalize: options.finalize,
            });
        }
        let mut unbound = request.clone();
        unbound.review = None;
        let bytes = serde_json::to_vec(&unbound).map_err(|_| "Invalid batch")?;
        let state = serde_json::to_vec(&(
            self.vault_wallet
                .public_descriptor(KeychainKind::External)
                .to_string(),
            self.account_generation(),
            self.chain_state_generation(),
            self.asset_data_generation(),
            self.wallet_data_generation(),
            self.dapp_read_generation,
            self.generic_review_plan_bindings(request)?,
            self.signature_authorization_binding(request)?,
            declared_plan.as_ref().map(|p| &p.state_sha256),
            crate::review_authority::ReviewAuthority::capture(self, external)?,
        ))
        .map_err(|_| "Invalid review state")?;
        let plan = PsbtBatchSigningPlanV1 {
            version: 1,
            request_sha256: bitcoin::hashes::sha256::Hash::hash(&bytes).to_string(),
            state_sha256: bitcoin::hashes::sha256::Hash::hash(&state).to_string(),
            entries,
        };
        plan.validate()?;
        if request.review.as_ref().is_some_and(|review| {
            review.request_sha256 != plan.request_sha256 || review.state_sha256 != plan.state_sha256
        }) {
            return Err("Security Violation: Signing review is stale or changed".into());
        }
        Ok(plan)
    }

    /// Selected inputs the batch may sign through a script path: exactly one
    /// approved inscription-reveal leaf (see [`Self::approved_inscription_leaves`])
    /// and no other taproot signing data. Any other script-path input stays
    /// refused by `verify_prepared_operations_with_script_paths`. Device
    /// batches never sign script paths here.
    pub(crate) fn batch_script_path_inputs(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        external: bool,
    ) -> Result<std::collections::BTreeMap<usize, BatchRevealInput>, String> {
        let mut resolved = std::collections::BTreeMap::new();
        if external || !matches!(self.kind, WalletKind::Seed { .. }) {
            return Ok(resolved);
        }
        let approved = self.approved_inscription_leaves(psbt, Some(indices))?;
        let account = self.active_derivation_account();
        let index = self.key_index(0);
        let signer_key = self.derive_public_key_for_chain_internal(86, account, 0, index)?;
        let coin = u32::from(self.network() != Network::Bitcoin);
        for &input_index in indices {
            let input = &psbt.inputs[input_index];
            let mut leaves = approved
                .iter()
                .filter(|leaf| leaf.input_index == input_index);
            let (Some(leaf), None) = (leaves.next(), leaves.next()) else {
                continue;
            };
            let prevout = psbt
                .spend_utxo(input_index)
                .map_err(|_| "Missing selected prevout")?;
            if input.tap_scripts.len() != 1
                || input.tap_key_origins.len() != 1
                || !input.tap_script_sigs.is_empty()
                || input.tap_key_sig.is_some()
                || input.tap_merkle_root.is_some()
                || input.witness_script.is_some()
                || input.redeem_script.is_some()
                || !input.partial_sigs.is_empty()
                || !input.bip32_derivation.is_empty()
                || input
                    .tap_internal_key
                    .is_some_and(|key| key != leaf.control_block.internal_key)
                || !prevout.script_pubkey.is_p2tr()
                || leaf.pubkey.to_string() != signer_key
            {
                continue;
            }
            resolved.insert(
                input_index,
                BatchRevealInput {
                    leaf: leaf.clone(),
                    derivation_path: format!("m/86'/{coin}'/{account}'/0/{index}"),
                },
            );
        }
        Ok(resolved)
    }

    fn batch_script_path_keys(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        external: bool,
    ) -> Result<std::collections::BTreeMap<usize, (String, String)>, String> {
        Ok(self
            .batch_script_path_inputs(psbt, indices, external)?
            .into_iter()
            .map(|(index, reveal)| {
                (
                    index,
                    (reveal.leaf.pubkey.to_string(), reveal.derivation_path),
                )
            })
            .collect())
    }

    /// A commit this batch may vouch for: every input is a classified,
    /// currently unspent wallet coin that carries no inscription, rune or rare
    /// sat, and the transaction has no runestone. Its outputs therefore hold
    /// only common sats from this wallet, at values the unsigned transaction
    /// states exactly.
    fn batch_commit_is_plain(&self, psbt: &Psbt) -> bool {
        if !self.asset_state_is_current()
            || ordinals::Runestone::decipher(&psbt.unsigned_tx).is_some()
        {
            return false;
        }
        let unspent: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet))
            .map(|utxo| (utxo.outpoint, utxo.txout))
            .collect();
        (0..psbt.inputs.len()).all(|index| {
            let outpoint = psbt.unsigned_tx.input[index].previous_output;
            psbt.spend_utxo(index).is_ok_and(|prevout| {
                unspent.get(&outpoint) == Some(prevout)
                    && self.owns_output_script(&prevout.script_pubkey)
            }) && self.classified_outpoints.contains(&outpoint)
                && !self.inscribed_utxos.contains(&outpoint)
                && !self.rare_sat_outpoints.contains_key(&outpoint)
                && !self.outpoint_runes.contains_key(&outpoint)
        })
    }

    /// True when entry `position` is an inscription reveal whose every input
    /// that is not a wallet script spends an output of a plain commit
    /// ([`Self::batch_commit_is_plain`]) carried by another entry of this
    /// batch, through an approved reveal leaf with an ord envelope. Such an
    /// entry needs no backend review: the commit it spends is this wallet's
    /// own, and need not be broadcast yet.
    pub(crate) fn in_batch_reveal(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        position: usize,
    ) -> Result<bool, String> {
        use base64::Engine;
        let decode = |entry: &crate::psbt_batch::PsbtSigningEntryV1| -> Option<Psbt> {
            if entry.purchase.is_some() || entry.sale.is_some() || entry.parent_evidence.is_some() {
                return None;
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&entry.psbt)
                .ok()?;
            let mut psbt = Psbt::deserialize(&bytes).ok()?;
            self.enrich_and_validate_prevouts(&mut psbt).ok()?;
            Some(psbt)
        };
        let Some(entry) = request.entries.get(position) else {
            return Ok(false);
        };
        let Some(psbt) = decode(entry) else {
            return Ok(false);
        };
        if ordinals::Runestone::decipher(&psbt.unsigned_tx).is_some() {
            return Ok(false);
        }
        let Ok(indices) = self.selected_signing_inputs(&psbt, Some(&entry.effective_options()?))
        else {
            return Ok(false);
        };
        let reveals = self.batch_script_path_inputs(&psbt, &indices, false)?;
        let mut foreign = 0usize;
        for index in 0..psbt.inputs.len() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "Missing selected prevout")?;
            if self.owns_output_script(&prevout.script_pubkey) {
                continue;
            }
            foreign += 1;
            let Some(reveal) = reveals.get(&index) else {
                return Ok(false);
            };
            if !Self::tapscript_has_ord_envelope(&reveal.leaf.script) {
                return Ok(false);
            }
            let outpoint = psbt.unsigned_tx.input[index].previous_output;
            let mut commits = request
                .entries
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != position)
                .filter_map(|(_, sibling)| decode(sibling))
                .filter(|commit| commit.unsigned_tx.compute_txid() == outpoint.txid);
            let (Some(commit), None) = (commits.next(), commits.next()) else {
                return Ok(false);
            };
            if commit.unsigned_tx.output.get(outpoint.vout as usize) != Some(prevout)
                || !self.batch_commit_is_plain(&commit)
            {
                return Ok(false);
            }
        }
        Ok(foreign > 0)
    }

    /// Entry ids that the wallet reviews locally as batch reveals. Hosts skip the
    /// backend generic review for exactly these entries, and use the wallet's
    /// own analysis for their display.
    pub fn batch_reveal_entry_ids(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<Vec<String>, String> {
        request.validate()?;
        let mut ids = Vec::new();
        for (position, entry) in request.entries.iter().enumerate() {
            if self.in_batch_reveal(request, position)? {
                ids.push(entry.id.clone());
            }
        }
        Ok(ids)
    }

    /// Sign-only, synchronous and all-or-nothing at the result boundary. No
    /// transaction is broadcast and no callback receives a partial result.
    pub fn sign_psbt_batch(
        &mut self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<Vec<crate::psbt_batch::SignedPsbtEntryV1>, String> {
        if request.review.is_none() {
            return Err("Security Violation: Batch signing review is required".into());
        }
        self.preflight_psbt_batch_plan(request)?;
        if request.entries.iter().all(|entry| entry.sale.is_some())
            && self.signature_authorization_binding(request)?.is_none()
        {
            return self.sign_sale_batch(request);
        }
        let declared = self.declared_sale_subrequest(request)?;
        let declared_results = declared
            .as_ref()
            .map(|r| self.sign_sale_batch(r))
            .transpose()?
            .unwrap_or_default();
        let mut results = Vec::with_capacity(request.entries.len());
        for (position, entry) in request.entries.iter().enumerate() {
            if let Some(prepared) = self.signature_authorization_prepared(request, position)? {
                results.push(self.sign_prepared_authorization_entry(entry, prepared)?);
                continue;
            }
            if entry.sale.is_some() {
                results.push(
                    declared_results
                        .iter()
                        .find(|r| r.id == entry.id)
                        .ok_or("sale.review_required")?
                        .clone(),
                );
                continue;
            }
            let psbt = self.sign_psbt(&entry.psbt, Some(entry.effective_options()?))?;
            results.push(crate::psbt_batch::SignedPsbtEntryV1 {
                id: entry.id.clone(),
                psbt,
                encoding: "base64".into(),
            });
        }
        if serde_json::to_vec(&results)
            .map_err(|_| "Batch response serialization failed")?
            .len()
            > 2 * 1024 * 1024
        {
            return Err("Batch response exceeds size bound".into());
        }
        Ok(results)
    }

    /// Sign an internally constructed Rune transfer after revalidating the
    /// exact recipient, amount, Rune change ownership, and zero-burn contract.
    pub fn sign_rune_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|e| format!("Security Violation: {e}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, true)
    }

    /// Sign an internally constructed Bitcoin transfer only after revalidating
    /// its exact recipient, amount, input set, change ownership, and fee.
    pub fn sign_bitcoin_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Sign an ordinary Companion transfer after validating its minimal wire
    /// PSBT and independently restoring derivation metadata from this wallet.
    ///
    /// The receiver cannot influence the key paths used for signing: validation
    /// happens before enrichment and enrichment consults only the phone's live
    /// wallet descriptors and owned UTXOs.
    pub fn sign_companion_bitcoin_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, false)
    }

    /// Sign a first-party constructed Companion transaction after validating
    /// its exact operation-specific intent and independently restoring key
    /// origins from this wallet.
    ///
    /// The receiver-supplied PSBT is treated as a minimal, hostile transport
    /// object. CPFP, cancellation, inscription transfer, and coin-control
    /// semantics are all enforced by `validate_constructed_transaction_psbt`
    /// before phone-local descriptor metadata is added.
    pub fn sign_companion_constructed_transaction_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, false)
    }

    /// Sign a first-party Rune transfer received over the Companion boundary.
    ///
    /// Rune allocation, recipient, amount, wallet-owned change, and zero-burn
    /// invariants are checked before key origins are reconstructed from the
    /// phone wallet. The validated Rune default-transfer policy is then carried
    /// into the ordinary signing engine.
    pub fn sign_companion_rune_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, true)
    }

    /// Sign a first-party constructed transaction only after its exact template
    /// and operation-specific invariants have been revalidated.
    pub fn sign_constructed_transaction_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Prepare a PSBT for external signing (e.g. on a hardware wallet).
    ///
    /// Performs the pre-sign checks and enrichment that `sign_psbt` does
    /// (UTXO enrichment, sighash validation, bounds checks, Ordinal Shield),
    /// then returns the enriched PSBT as base64 for device signing.
    pub fn prepare_external_sign_psbt(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        self.prepare_external_sign_psbt_with_policy(psbt_base64, options, false)
    }

    fn prepare_external_sign_psbt_with_policy(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<String, String> {
        let (original, mut psbt, indices) = self.prepare_selected_psbt(
            psbt_base64,
            options.as_ref(),
            allow_validated_rune_default_transfer,
        )?;
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                *input = original.inputs[index].clone();
            }
        }
        // Output enrichment is public metadata for device change recognition.
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Prepare a PSBT and enforce an adapter-supplied signer capability set.
    ///
    /// New hardware-wallet integrations should use this method instead of
    /// dispatching the output of [`Self::prepare_external_sign_psbt`] directly.
    /// Requirements are derived from the exact enriched PSBT and checked before
    /// the caller can send it to a device.
    pub fn prepare_external_signing_request(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    /// Validate an exact Rune transfer intent before permitting its intentional
    /// default-transfer allocation to cross an external signer boundary.
    pub fn prepare_external_rune_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;

        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, true)
    }

    /// Validate an exact ordinary Bitcoin transfer before allowing it to cross
    /// an external signer boundary.
    pub fn prepare_external_bitcoin_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    /// Validate an exact first-party construction before allowing it to cross
    /// an external signer boundary.
    pub fn prepare_external_constructed_transaction_signing_request(
        &self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    fn prepare_external_signing_request_with_policy(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::{
            check_external_signer_compatibility_v2, derive_external_signing_operation_plan_v1,
            derive_external_signing_requirements_v2, PrepareExternalSigningErrorV2,
            PreparedExternalSigningRequestV2, EXTERNAL_SIGNING_SCHEMA_V2,
        };
        use base64::Engine;

        let selected_options = options.clone();
        let prepared_psbt_base64 = self
            .prepare_external_sign_psbt_with_policy(
                psbt_base64,
                options,
                allow_validated_rune_default_transfer,
            )
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let prepared_psbt_base64 = self
            .enrich_psbt_key_origins(&prepared_psbt_base64)
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let prepared_bytes = base64::engine::general_purpose::STANDARD
            .decode(&prepared_psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
                message: format!("prepared PSBT base64 is invalid: {error}"),
            })?;
        let prepared_psbt = Psbt::deserialize(&prepared_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::RequirementsInvalid {
                message: format!("prepared PSBT is invalid: {error}"),
            }
        })?;
        // Selection comes from wallet ownership, even when the caller omitted
        // sign_inputs. A foreign input is never a requested device operation.
        let required_input_indices = self
            .selected_signing_inputs(&prepared_psbt, selected_options.as_ref())
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let requirements =
            derive_external_signing_requirements_v2(&prepared_psbt, Some(&required_input_indices))
                .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
                    message: error.to_string(),
                })?;
        let compatibility = check_external_signer_compatibility_v2(&requirements, capabilities);
        if !compatibility.compatible {
            return Err(PrepareExternalSigningErrorV2::CapabilityRejected {
                requirements,
                compatibility,
            });
        }
        let signing_plan = self
            .external_signing_plan_for_device(&prepared_psbt)
            .map_err(|message| PrepareExternalSigningErrorV2::RequirementsInvalid { message })?;
        let operation_plan = derive_external_signing_operation_plan_v1(
            &prepared_psbt,
            &required_input_indices,
            selected_options
                .as_ref()
                .is_some_and(|options| options.finalize),
            self.network(),
        )
        .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
            message: error.to_string(),
        })?;
        let device_signing_passes = crate::external_passes::derive_device_signing_passes(
            &prepared_psbt,
            &operation_plan,
            &signing_plan,
        )
        .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
            message: error.to_string(),
        })?;

        Ok(PreparedExternalSigningRequestV2 {
            schema_version: EXTERNAL_SIGNING_SCHEMA_V2,
            prepared_psbt_base64,
            requirements,
            signing_plan,
            operation_plan,
            device_signing_passes,
        })
    }

    fn external_signing_plan_for_device(
        &self,
        prepared_psbt: &Psbt,
    ) -> Result<crate::external_signing::ExternalSigningPlanV2, String> {
        let mut signing_plan =
            crate::external_signing::derive_external_signing_plan_v2(prepared_psbt, self.network())
                .map_err(|error| error.to_string())?;
        // Public PSBT origins do not prove change ownership. Preserve those
        // records in the canonical PSBT, but never turn a foreign output into
        // path-based device change merely because it carries an origin hint.
        for output in &mut signing_plan.outputs {
            let script = prepared_psbt.unsigned_tx.output[output.index]
                .script_pubkey
                .clone();
            if !std::iter::once(&self.vault_wallet)
                .chain(self.payment_wallet.iter())
                .any(|wallet| wallet.derivation_of_spk(script.clone()).is_some())
            {
                output.derivation = None;
            }
        }
        Ok(signing_plan)
    }

    /// Fill the derivation metadata an external signer (e.g. a Ledger) needs on
    /// every wallet-owned input:
    /// - taproot inputs gain `tap_internal_key` + `tap_key_origins`,
    /// - segwit-v0 inputs gain `bip32_derivation` **and** `non_witness_utxo`
    ///   (the Ledger Bitcoin app refuses to sign a segwit-v0 input that carries
    ///   only `witness_utxo` — a fee-attack defense).
    ///
    /// `witness_utxo` is backfilled from owned UTXOs first so the script can be
    /// resolved. Inputs whose script the wallet does not own are left untouched.
    /// Idempotent: a PSBT already built by BDK (whose descriptors carry the key
    /// origins) is unchanged. Needed because the hand-rolled planners
    /// (`plan_consolidate_tx`, `plan_salvage_tx`, `create_rune_transfer`) attach
    /// only `witness_utxo`.
    pub fn enrich_psbt_key_origins(&self, psbt_base64: &str) -> Result<String, String> {
        use base64::Engine;
        use bdk_wallet::miniscript::psbt::PsbtExt;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;
        let mut psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;

        // Backfill witness_utxo from owned UTXOs so the spk resolves (mirrors
        // prepare_external_sign_psbt's known-utxo pass).
        let mut known_utxos = std::collections::HashMap::new();
        let collect_utxos =
            |w: &Wallet, map: &mut std::collections::HashMap<bitcoin::OutPoint, bitcoin::TxOut>| {
                for utxo in self.current_unspent(w) {
                    map.insert(utxo.outpoint, utxo.txout);
                }
            };
        collect_utxos(&self.vault_wallet, &mut known_utxos);
        if let Some(w) = &self.payment_wallet {
            collect_utxos(w, &mut known_utxos);
        }

        let input_count = psbt.unsigned_tx.input.len();
        for i in 0..input_count {
            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            if psbt.inputs[i].witness_utxo.is_none() && psbt.inputs[i].non_witness_utxo.is_none() {
                if let Some(txout) = known_utxos.get(&outpoint) {
                    psbt.inputs[i].witness_utxo = Some(txout.clone());
                }
            }

            // Resolve this input's script_pubkey.
            let Some(spk) = psbt.inputs[i]
                .witness_utxo
                .as_ref()
                .map(|txout| txout.script_pubkey.clone())
                .or_else(|| {
                    psbt.inputs[i]
                        .non_witness_utxo
                        .as_ref()
                        .and_then(|tx| tx.output.get(outpoint.vout as usize))
                        .map(|txout| txout.script_pubkey.clone())
                })
            else {
                continue; // foreign / unresolvable input
            };

            // Find the owning wallet (vault first, then payment) and its
            // definite descriptor for this spk, then let miniscript populate the
            // key-origin / internal-key metadata (checked: it re-derives the spk).
            for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
                let Some((keychain, child)) = wallet.derivation_of_spk(spk.clone()) else {
                    continue;
                };
                let descriptor = wallet.public_descriptor(keychain);
                let derived = descriptor
                    .at_derivation_index(child)
                    .map_err(|e| format!("Derivation index error: {e}"))?;
                let is_taproot = matches!(
                    derived.desc_type(),
                    bdk_wallet::miniscript::descriptor::DescriptorType::Tr
                );
                psbt.update_input_with_descriptor(i, &derived)
                    .map_err(|e| format!("Failed to enrich input {i}: {e}"))?;

                // Non-taproot inputs additionally need the full previous tx.
                if !is_taproot {
                    if let Some(wallet_tx) = wallet.get_tx(outpoint.txid) {
                        psbt.inputs[i].non_witness_utxo =
                            Some(wallet_tx.tx_node.tx.as_ref().clone());
                    }
                }
                break;
            }
        }

        // Change recognition is part of the device safety model. Enrich every
        // wallet-owned output with the exact derivation so non-PSBT transports
        // can send a path instead of presenting change as an external payment.
        let output_count = psbt.unsigned_tx.output.len();
        for i in 0..output_count {
            let spk = psbt.unsigned_tx.output[i].script_pubkey.clone();
            for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
                let Some((keychain, child)) = wallet.derivation_of_spk(spk.clone()) else {
                    continue;
                };
                let descriptor = wallet.public_descriptor(keychain);
                let derived = descriptor
                    .at_derivation_index(child)
                    .map_err(|e| format!("Derivation index error: {e}"))?;
                psbt.update_output_with_descriptor(i, &derived)
                    .map_err(|e| format!("Failed to enrich output {i}: {e}"))?;
                break;
            }
        }

        Ok(base64::engine::general_purpose::STANDARD.encode(psbt.serialize()))
    }

    /// Merge the finalized scripts/witnesses from a signer-returned raw
    /// transaction into the exact prepared PSBT.
    ///
    /// Some hardware APIs (notably Trezor Connect) return a signed transaction
    /// rather than a signed PSBT. Every unsigned field is compared before any
    /// witness data is accepted; the normal external-PSBT verifier still runs
    /// afterwards and enforces the requested signing scope.
    pub fn apply_external_signed_transaction(
        &self,
        prepared_psbt_base64: &str,
        signed_transaction_hex: &str,
    ) -> Result<String, String> {
        use base64::Engine;
        use bitcoin::consensus::deserialize;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(prepared_psbt_base64)
            .map_err(|e| format!("Invalid prepared PSBT base64: {e}"))?;
        let mut psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid prepared PSBT: {e}"))?;
        let signed_bytes = hex::decode(signed_transaction_hex)
            .map_err(|e| format!("Invalid signed transaction hex: {e}"))?;
        let signed_tx: bitcoin::Transaction =
            deserialize(&signed_bytes).map_err(|e| format!("Invalid signed transaction: {e}"))?;
        let unsigned_tx = &psbt.unsigned_tx;

        if signed_tx.version != unsigned_tx.version
            || signed_tx.lock_time != unsigned_tx.lock_time
            || signed_tx.input.len() != unsigned_tx.input.len()
            || signed_tx.output != unsigned_tx.output
        {
            return Err("Security Violation: Device returned a modified transaction.".to_string());
        }

        for (index, (signed_input, unsigned_input)) in signed_tx
            .input
            .iter()
            .zip(unsigned_tx.input.iter())
            .enumerate()
        {
            if signed_input.previous_output != unsigned_input.previous_output
                || signed_input.sequence != unsigned_input.sequence
            {
                return Err(format!(
                    "Security Violation: Device modified input #{index}."
                ));
            }
            if signed_input.script_sig.is_empty() && signed_input.witness.is_empty() {
                continue;
            }
            if !signed_input.script_sig.is_empty() {
                psbt.inputs[index].final_script_sig = Some(signed_input.script_sig.clone());
            }
            if !signed_input.witness.is_empty() {
                psbt.inputs[index].final_script_witness = Some(signed_input.witness.clone());
            }
        }

        Ok(base64::engine::general_purpose::STANDARD.encode(psbt.serialize()))
    }

    /// Verify independent SDK-scoped passes against the original canonical
    /// PSBT, then merge only their exact selected signatures. No partial result
    /// is returned if any pass, metadata or cryptographic check fails.
    pub fn verify_external_signing_passes(
        &self,
        canonical_psbt_base64: &str,
        signed_passes: &[String],
        required_input_indices: Option<&[usize]>,
        finalize: bool,
    ) -> Result<String, String> {
        use crate::external_passes::{
            derive_device_signing_passes, validate_device_return_metadata,
        };
        use crate::external_signing::derive_external_signing_operation_plan_v1;
        use base64::{engine::general_purpose::STANDARD, Engine};
        let decode = |encoded: &str| -> Result<Psbt, String> {
            if encoded.len() > 4 * (4usize * 1024 * 1024).div_ceil(3) {
                return Err("Device PSBT exceeds the resource limit".into());
            }
            let bytes = STANDARD
                .decode(encoded)
                .map_err(|_| "Invalid device PSBT base64")?;
            Psbt::deserialize(&bytes).map_err(|_| "Invalid device PSBT".into())
        };
        if signed_passes.is_empty() || signed_passes.len() > 8 {
            return Err("Security Violation: Invalid device signing pass count".into());
        }
        let original = decode(canonical_psbt_base64)?;
        let selected = self.selected_signing_inputs(
            &original,
            Some(&SignOptions {
                sign_inputs: required_input_indices.map(<[usize]>::to_vec),
                ..Default::default()
            }),
        )?;
        let operations = derive_external_signing_operation_plan_v1(
            &original,
            &selected,
            finalize,
            self.network(),
        )
        .map_err(|error| error.to_string())?;
        let signing = self.external_signing_plan_for_device(&original)?;
        let passes = derive_device_signing_passes(&original, &operations, &signing)
            .map_err(|error| error.to_string())?;
        if passes.len() != signed_passes.len() {
            return Err("Security Violation: Device signing pass coverage changed".into());
        }
        let mut merged = original.clone();
        for (pass, returned) in passes.iter().zip(signed_passes) {
            let before = decode(&pass.psbt_base64)?;
            if returned.len() > 4 * (4usize * 1024 * 1024).div_ceil(3) {
                return Err("Device PSBT exceeds the resource limit".into());
            }
            let bytes = STANDARD
                .decode(returned)
                .map_err(|_| "Invalid device PSBT base64")?;
            let after = crate::device_psbt_v2::decode_return(&bytes, &before)?;
            validate_device_return_metadata(&before, &after, &pass.input_indices)?;
            let normalized = STANDARD.encode(after.serialize());
            let checked = self.verify_external_signed_psbt(
                &pass.psbt_base64,
                &normalized,
                Some(&pass.input_indices),
                false,
            )?;
            let checked = decode(&checked)?;
            for &index in &pass.input_indices {
                let target = &mut merged.inputs[index];
                let verified = &checked.inputs[index];
                target.partial_sigs.clone_from(&verified.partial_sigs);
                target.tap_key_sig = verified.tap_key_sig;
                target.tap_script_sigs.clone_from(&verified.tap_script_sigs);
                target
                    .final_script_sig
                    .clone_from(&verified.final_script_sig);
                target
                    .final_script_witness
                    .clone_from(&verified.final_script_witness);
            }
        }
        let merged = STANDARD.encode(merged.serialize());
        let verified = self.verify_external_signed_psbt(
            canonical_psbt_base64,
            &merged,
            Some(&selected),
            finalize,
        )?;
        if finalize {
            return Ok(verified);
        }
        // This route uses separate SDK copies: selected origins in the
        // canonical result no longer need the legacy multi-pass cleanup.
        let mut result = decode(&verified)?;
        for &index in &selected {
            result.inputs[index]
                .bip32_derivation
                .clone_from(&original.inputs[index].bip32_derivation);
            result.inputs[index]
                .tap_key_origins
                .clone_from(&original.inputs[index].tap_key_origins);
        }
        Ok(STANDARD.encode(result.serialize()))
    }

    /// Verify a PSBT that was signed externally (e.g. by a hardware wallet).
    ///
    /// Ensures unsigned transaction bytes are unchanged and only expected inputs
    /// gained signatures, then optionally finalizes and returns base64.
    pub fn verify_external_signed_psbt(
        &self,
        original_psbt_base64: &str,
        signed_psbt_base64: &str,
        required_input_indices: Option<&[usize]>,
        finalize: bool,
    ) -> Result<String, String> {
        use base64::Engine;
        use bitcoin::consensus::Encodable;

        let decode = |b64: &str, label: &str| -> Result<Psbt, String> {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| format!("Invalid base64 in {label}: {e}"))?;
            Psbt::deserialize(&bytes).map_err(|e| format!("Invalid PSBT in {label}: {e}"))
        };

        let original = decode(original_psbt_base64, "original")?;
        let mut signed = decode(signed_psbt_base64, "signed")?;

        let mut orig_tx_bytes = Vec::new();
        original
            .unsigned_tx
            .consensus_encode(&mut orig_tx_bytes)
            .map_err(|e| format!("Failed to encode original tx: {e}"))?;

        let mut signed_tx_bytes = Vec::new();
        signed
            .unsigned_tx
            .consensus_encode(&mut signed_tx_bytes)
            .map_err(|e| format!("Failed to encode signed tx: {e}"))?;

        if orig_tx_bytes != signed_tx_bytes {
            return Err(
                "Security Violation: Device returned a PSBT with a modified transaction. \
                 The unsigned_tx bytes do not match the original."
                    .to_string(),
            );
        }

        let check_indices = match required_input_indices {
            Some(indices) => indices.to_vec(),
            None => self.selected_signing_inputs(&original, None)?,
        };
        let selected: std::collections::HashSet<_> = check_indices.iter().copied().collect();
        if selected.len() != check_indices.len() {
            return Err("Security Violation: Duplicate required input index".into());
        }
        for (index, (before, after)) in original.inputs.iter().zip(&signed.inputs).enumerate() {
            if !selected.contains(&index) && before != after {
                return Err(format!("Security Violation: Input #{index} received an unauthorized signature or metadata change (not in required_input_indices)"));
            }
            if before
                .tap_key_sig
                .is_some_and(|signature| after.tap_key_sig != Some(signature))
                || before
                    .partial_sigs
                    .iter()
                    .any(|(key, signature)| after.partial_sigs.get(key) != Some(signature))
                || before
                    .tap_script_sigs
                    .iter()
                    .any(|(key, signature)| after.tap_script_sigs.get(key) != Some(signature))
                || before
                    .final_script_sig
                    .as_ref()
                    .is_some_and(|script| after.final_script_sig.as_ref() != Some(script))
                || before
                    .final_script_witness
                    .as_ref()
                    .is_some_and(|witness| after.final_script_witness.as_ref() != Some(witness))
            {
                return Err(
                    "Security Violation: Existing signature or witness was removed or changed"
                        .into(),
                );
            }
        }
        if check_indices.is_empty() {
            return Err("Security Violation: No wallet signing operations selected".into());
        }

        // Verify signatures against the caller-approved PSBT metadata, never metadata
        // returned by the untrusted device. A signer may add signatures/final witnesses,
        // but it cannot redefine prevout values or scripts to make a bogus signature pass.
        let mut verification_psbt = original.clone();
        for (verification_input, signed_input) in verification_psbt
            .inputs
            .iter_mut()
            .zip(signed.inputs.iter())
        {
            verification_input.tap_key_sig = signed_input.tap_key_sig;
            verification_input
                .tap_script_sigs
                .clone_from(&signed_input.tap_script_sigs);
            verification_input
                .partial_sigs
                .clone_from(&signed_input.partial_sigs);
            verification_input
                .final_script_witness
                .clone_from(&signed_input.final_script_witness);
            verification_input
                .final_script_sig
                .clone_from(&signed_input.final_script_sig);
        }

        for &idx in &check_indices {
            if idx >= signed.inputs.len() {
                return Err(format!(
                    "Security Violation: required input index {idx} is out of bounds"
                ));
            }

            let input = &signed.inputs[idx];
            let has_signature = input.tap_key_sig.is_some()
                || !input.tap_script_sigs.is_empty()
                || !input.partial_sigs.is_empty()
                || input.final_script_witness.is_some()
                || input.final_script_sig.is_some();

            if !has_signature {
                return Err(format!(
                    "Security Violation: Required input #{idx} was not signed by the device"
                ));
            }

            verify_external_input_signatures(&verification_psbt, idx)?;
        }

        // Return approved metadata, with only the selected signature fields
        // copied from the device. Foreign records and output metadata survive
        // byte-for-byte; a signer cannot redefine the transaction's facts.
        signed = verification_psbt;
        if finalize {
            self.finalize_selected_inputs(&mut signed, &check_indices)?;
        } else {
            // Retain the established selected-input hardware multi-pass cleanup.
            for &index in &check_indices {
                signed.inputs[index].bip32_derivation.clear();
                signed.inputs[index].tap_key_origins.clear();
            }
        }

        let verified_bytes = signed.serialize();
        Ok(base64::engine::general_purpose::STANDARD.encode(&verified_bytes))
    }

    /// Analyzes a PSBT for Ordinal Shield protection.
    /// Returns a JSON string containing the `AnalysisResult`.
    /// Fills display metadata (name/divisibility/symbol) onto a rune amount
    /// from the wallet's rune metadata cache.
    fn enrich_rune_amount(&self, id: &str, amount: u128) -> crate::ordinals::runes::RuneAmount {
        let mut rune_amount = crate::ordinals::runes::RuneAmount::new(id.to_string(), amount);
        if let Some(info) = self.signing_rune_info(id) {
            rune_amount.name = Some(info.spaced_rune.clone());
            rune_amount.divisibility = Some(info.divisibility);
            rune_amount.symbol.clone_from(&info.symbol);
        }
        rune_amount
    }

    fn enrich_rune_amounts(&self, amounts: &mut [crate::ordinals::runes::RuneAmount]) {
        for rune_amount in amounts {
            if let Some(info) = self.signing_rune_info(&rune_amount.rune_id) {
                rune_amount.name = Some(info.spaced_rune.clone());
                rune_amount.divisibility = Some(info.divisibility);
                rune_amount.symbol.clone_from(&info.symbol);
            }
        }
    }

    /// Post-processes an analysis with wallet ownership context: descriptor-
    /// true `is_mine` on inputs and `is_change` on outputs, rune display
    /// metadata from the cache, and the "runes default-transfer to a foreign
    /// output" Danger escalation the shield cannot decide without ownership.
    pub(crate) fn apply_wallet_context_to_analysis(
        &self,
        analysis: &mut crate::ordinals::shield::AnalysisResult,
    ) {
        use bitcoin::ScriptBuf;

        let script_is_mine = |hex: &str| -> Option<ScriptBuf> { ScriptBuf::from_hex(hex).ok() };
        let is_mine = |spk: &ScriptBuf| -> bool {
            self.vault_wallet.is_mine(spk.clone())
                || self
                    .payment_wallet
                    .as_ref()
                    .is_some_and(|wallet| wallet.is_mine(spk.clone()))
        };
        let is_change = |spk: &ScriptBuf| -> bool {
            let internal = |wallet: &Wallet| {
                wallet
                    .derivation_of_spk(spk.clone())
                    .is_some_and(|(keychain, _)| keychain == KeychainKind::Internal)
            };
            internal(&self.vault_wallet) || self.payment_wallet.as_ref().is_some_and(internal)
        };

        let observed = self.chain_observed_at_unix.is_some_and(|time| {
            time <= wasm_now_secs() && wasm_now_secs().saturating_sub(time) <= 120
        });
        use crate::review_facts::InputConfirmationStatus as Status;
        let confirmations: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| {
                self.current_unspent(wallet).map(|u| {
                    let status = match u.chain_position {
                        bdk_chain::ChainPosition::Confirmed { .. } => Status::Confirmed,
                        bdk_chain::ChainPosition::Unconfirmed {
                            last_seen: Some(at),
                            ..
                        } if at <= wasm_now_secs() && wasm_now_secs().saturating_sub(at) <= 120 => {
                            Status::Unconfirmed
                        }
                        bdk_chain::ChainPosition::Unconfirmed { .. } => Status::Unknown,
                    };
                    (u.outpoint.to_string(), status)
                })
            })
            .collect();
        for input in &mut analysis.inputs {
            if let Some(spk) = script_is_mine(&input.script_pubkey) {
                input.is_mine = input.is_mine || is_mine(&spk);
            }
            if input.is_mine {
                use crate::review_facts::InputConfirmationStatus::Unknown;
                input.confirmation = Some(if observed {
                    confirmations
                        .get(&format!("{}:{}", input.txid, input.vout))
                        .copied()
                        .unwrap_or(Unknown)
                } else {
                    Unknown
                });
            }
            self.enrich_rune_amounts(&mut input.runes);
        }

        let mut default_transfer_target_is_mine = true;
        let mut first_non_op_return_seen = false;
        for output in &mut analysis.outputs {
            if let Some(spk) = script_is_mine(&output.script_pubkey) {
                output.is_change = output.is_change || is_change(&spk);
                if !first_non_op_return_seen && !output.is_op_return {
                    first_non_op_return_seen = true;
                    default_transfer_target_is_mine = is_mine(&spk);
                }
            }
            self.enrich_rune_amounts(&mut output.runes);
        }

        if let Some(actions) = &mut analysis.rune_actions {
            self.enrich_rune_amounts(&mut actions.burned);
            if actions.default_transfer_without_runestone && !default_transfer_target_is_mine {
                analysis.warning_level = crate::ordinals::shield::WarningLevel::Danger;
                analysis
                    .findings
                    .push(crate::review_facts::ReviewFindingV1::new(
                        crate::review_facts::FindingCode::RuneDefaultExternal,
                        crate::ordinals::shield::WarningLevel::Danger,
                        None,
                    ));
                analysis.warnings.push(
                    "Runes on the inputs would default-transfer to an output that does not belong to this wallet.".to_string(),
                );
            }
        }
    }

    /// Analyze a base64 PSBT with the wallet's full offline context
    /// (inscriptions, per-outpoint rune holdings, cached mint terms,
    /// descriptor ownership) and return the analysis as JSON.
    pub fn analyze_psbt(&self, psbt_base64: &str) -> Result<String, String> {
        // Use explicit path to avoid re-export issues if any
        use base64::Engine;

        // Decode PSBT
        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;

        let mut psbt = match Psbt::deserialize(&psbt_bytes) {
            Ok(p) => p,
            Err(e) => {
                return Err(format!("Invalid PSBT: {e}"));
            }
        };

        // Review rejects contradictory supplied proofs just as signing does.
        // This diagnostic API has no signing scope: the additional requirement
        // for missing foreign proofs belongs to the final selected signer policy,
        // so an unselected ECDSA input cannot block a Taproot-only request here.
        self.enrich_and_validate_prevouts(&mut psbt)?;

        let mut result = self.analyze_psbt_with_wallet_context(&psbt)?;
        crate::review_facts::apply_encoding_findings(&mut result, psbt_base64)?;

        serde_json::to_string(&result).map_err(|e| e.to_string())
    }

    /// Broadcast a signed PSBT to the network.
    /// Returns the transaction ID (txid) as a hex string.
    pub async fn broadcast(
        &mut self,
        signed_psbt_base64: &str,
        esplora_url: &str,
    ) -> Result<String, String> {
        use base64::Engine;

        // Decode PSBT from base64
        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(signed_psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;

        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;

        // Extract the finalized transaction
        let tx: Transaction = psbt
            .extract_tx()
            .map_err(|e| format!("Failed to extract tx: {e}"))?;

        // Broadcast via Esplora
        let client = configured_esplora_client(esplora_url).map_err(|error| {
            serialize_backend_failure(&BackendFailureV1::from_esplora(
                &error,
                BackendOperationV1::Connect,
            ))
        })?;

        broadcast_esplora_transaction(&client, &tx)
            .await
            .map(|txid| txid.to_string())
            .map_err(|failure| serialize_backend_failure(&failure))
    }

    /// Full BIP-322 proof for an explicitly selected active-account address.
    /// The virtual transaction is constructed inside the message domain.
    pub fn sign_message_full(
        &self,
        request: &crate::message_signing::full::FullMessageRequestV1,
    ) -> Result<String, crate::message_signing::MessageSigningError> {
        use crate::message_signing::{full::FullProofScheme, MessageSigningError};
        request.validate(self.network())?;
        if request.scheme != FullProofScheme::Bip322Full {
            return Err(MessageSigningError::InvalidRequest);
        }
        let owned = self
            .find_owned_address(&request.address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
            .ok_or(MessageSigningError::AddressNotOwned)?;
        let key = self
            .derive_private_key_internal(
                owned.purpose,
                self.active_derivation_account(),
                u32::from(owned.keychain != KeychainKind::External),
                owned.absolute_index,
            )
            .map_err(|_| MessageSigningError::CapabilityMissing)?;
        crate::message_signing::full::sign(request, self.network(), key, Vec::new())
    }

    /// Resolve only the expressly selected current-account outputs. This is a
    /// cached view, not a fresh backend assertion and not a holdings endpoint.
    pub fn message_funds_selection(
        &self,
        request: &crate::message_signing::full::FullMessageRequestV1,
    ) -> Result<
        Vec<crate::message_signing::full::DisclosedOutputV1>,
        crate::message_signing::MessageSigningError,
    > {
        use crate::message_signing::{
            full::{DisclosedOutputV1, FullProofScheme},
            MessageSigningError as Error,
        };
        request.validate(self.network())?;
        if request.scheme != FullProofScheme::ProofOfFunds {
            return Err(Error::InvalidSelection);
        }
        if self
            .find_owned_address(&request.address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
            .is_none()
        {
            return Err(Error::AddressNotOwned);
        }
        let mut result = Vec::new();
        for text in request
            .selected_outpoints
            .as_ref()
            .ok_or(Error::InvalidSelection)?
        {
            let outpoint =
                bitcoin::OutPoint::from_str(text).map_err(|_| Error::InvalidSelection)?;
            let found = std::iter::once(&self.vault_wallet)
                .chain(self.payment_wallet.iter())
                .find_map(|wallet| {
                    self.current_unspent(wallet)
                        .find(|u| u.outpoint == outpoint)
                });
            let output = found.ok_or(Error::InvalidSelection)?;
            if !output.txout.script_pubkey.is_p2wpkh() && !output.txout.script_pubkey.is_p2tr() {
                return Err(Error::UnsupportedScript);
            }
            let address = Address::from_script(&output.txout.script_pubkey, self.network())
                .map_err(|_| Error::UnsupportedScript)?;
            if self
                .find_owned_address(&address.to_string(), DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
                .is_none()
            {
                return Err(Error::AddressNotOwned);
            }
            result.push(DisclosedOutputV1 {
                outpoint: text.clone(),
                address: address.to_string(),
                value_sats: output.txout.value.to_sat(),
            });
        }
        Ok(result)
    }

    /// Cryptographic proof of an explicit cached selection. Callers must obtain
    /// separate fresh chain-state evidence before claiming funds remain unspent.
    /// The public dapp flow must also bind this exact selection to user consent.
    pub fn sign_message_funds_offline(
        &self,
        request: &crate::message_signing::full::FullMessageRequestV1,
    ) -> Result<String, crate::message_signing::MessageSigningError> {
        use crate::message_signing::{full::FundsInput, MessageSigningError as Error};
        // Finish validating the entire public selection before accessing any key.
        let selection = self.message_funds_selection(request)?;
        let mut funds = Vec::new();
        for output in selection {
            let address = Address::from_str(&output.address)
                .map_err(|_| Error::InvalidSelection)?
                .require_network(self.network())
                .map_err(|_| Error::InvalidSelection)?;
            let owned = self
                .find_owned_address(&output.address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
                .ok_or(Error::AddressNotOwned)?;
            let key = self
                .derive_private_key_internal(
                    owned.purpose,
                    self.active_derivation_account(),
                    u32::from(owned.keychain != KeychainKind::External),
                    owned.absolute_index,
                )
                .map_err(|_| Error::CapabilityMissing)?;
            funds.push(FundsInput {
                outpoint: bitcoin::OutPoint::from_str(&output.outpoint)
                    .map_err(|_| Error::InvalidSelection)?,
                txout: bitcoin::TxOut {
                    value: Amount::from_sat(output.value_sats),
                    script_pubkey: address.script_pubkey(),
                },
                key,
            });
        }
        let owned = self
            .find_owned_address(&request.address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
            .ok_or(Error::AddressNotOwned)?;
        let key = self
            .derive_private_key_internal(
                owned.purpose,
                self.active_derivation_account(),
                u32::from(owned.keychain != KeychainKind::External),
                owned.absolute_index,
            )
            .map_err(|_| Error::CapabilityMissing)?;
        crate::message_signing::full::sign(request, self.network(), key, funds)
    }

    /// Explicit witness proof for an owned active-account address. Native simple
    /// and historical Nested `SegWit` compatibility remain distinct request schemes.
    /// No caller-provided PSBT enters this message-only signing domain.
    pub fn sign_message_simple(
        &self,
        request: &crate::message_signing::SimpleMessageRequestV1,
    ) -> Result<String, crate::message_signing::MessageSigningError> {
        use crate::message_signing::MessageSigningError;
        let address = request.validate(self.network())?;
        let owned = self
            .find_owned_address(&request.address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
            .ok_or(MessageSigningError::AddressNotOwned)?;
        let key = self
            .derive_private_key_internal(
                owned.purpose,
                self.active_derivation_account(),
                u32::from(owned.keychain != KeychainKind::External),
                owned.absolute_index,
            )
            .map_err(|_| MessageSigningError::CapabilityMissing)?;
        crate::message_signing::sign_simple(request, &address, self.network(), key)
    }

    /// Sign a message with the private key corresponding to the given address.
    /// Supports both Vault (Taproot) and Payment (`SegWit`) addresses.
    pub fn sign_message(&self, address: &str, message: &str) -> Result<String, String> {
        use base64::Engine;
        use bitcoin::hashes::Hash;
        use bitcoin::secp256k1::{Message, Secp256k1};

        if let Some(watched) = self.watched_address() {
            if watched.to_string() == address {
                let _ = message;
                return Err(ZincError::CapabilityMissing.to_string());
            }
        }

        let owned = self
            .find_owned_address(address, DAPP_SIGN_ADDRESS_SEARCH_DEPTH)
            .ok_or_else(|| "Address not found in wallet".to_string())?;

        // 2. Derive Key
        let secp = Secp256k1::new();
        let chain = match owned.keychain {
            KeychainKind::External => 0,
            KeychainKind::Internal => 1,
        };
        let priv_key = self
            .derive_private_key_internal(
                owned.purpose,
                self.active_derivation_account(),
                chain,
                owned.absolute_index,
            )
            .map_err(|_| ZincError::CapabilityMissing.to_string())?;

        // 3. Sign Message
        let signature_hash = bitcoin::sign_message::signed_msg_hash(message);
        let msg = Message::from_digest(signature_hash.to_byte_array());

        let sig = secp.sign_ecdsa_recoverable(&msg, &priv_key);
        let (rec_id, sig_bytes_compact) = sig.serialize_compact();

        let mut header = 27 + u8::try_from(rec_id.to_i32()).unwrap();
        header += 4; // Always compressed

        let mut sig_bytes = Vec::with_capacity(65);
        sig_bytes.push(header);
        sig_bytes.extend_from_slice(&sig_bytes_compact);

        Ok(base64::engine::general_purpose::STANDARD.encode(&sig_bytes))
    }

    /// Derive the pairing signer secret key hex for this account.
    ///
    /// Uses a dedicated identity branch: `m/86'/coin'/account'/2/0`.
    ///
    /// SECURITY: this used to return `m/86'/coin'/account'/0/0` — the key whose
    /// BIP-86 tweak produces the wallet's primary funded taproot address. Its
    /// x-only pubkey is published as `NostrTransportEventV1.pubkey` and carried
    /// in cleartext as `wallet_pubkey_hex` in `PairingAckV1` / `SignIntentV1`,
    /// so anyone who saw a pairing message could derive the user's taproot
    /// address and read off their balance, inscriptions and full history. A
    /// published identity must not double as a spending key.
    ///
    /// Chain index 2 is outside BIP-44's external (0) and internal (1)
    /// keychains, so no descriptor this wallet builds ever derives it and the
    /// identity key can never hold funds.
    pub fn get_pairing_secret_key_hex(&self) -> Result<zeroize::Zeroizing<String>, String> {
        const PAIRING_IDENTITY_CHAIN: u32 = 2;
        const PAIRING_IDENTITY_INDEX: u32 = 0;

        let account = self.active_derivation_account();
        let key = self.derive_private_key_internal(
            86,
            account,
            PAIRING_IDENTITY_CHAIN,
            PAIRING_IDENTITY_INDEX,
        )?;
        Ok(zeroize::Zeroizing::new(hex::encode(key.secret_bytes())))
    }
    /// Derive the taproot public key for this account at `index`.
    pub fn get_taproot_public_key(&self, index: u32) -> Result<String, String> {
        self.derive_public_key(86, index)
    }

    /// Derive the payment public key for this account at `index`.
    ///
    /// In unified mode this uses the same key family as taproot.
    pub fn get_payment_public_key(&self, index: u32) -> Result<String, String> {
        // Dual uses the selected payment family, unified mirrors taproot.
        let purpose = if self.scheme == AddressScheme::Dual {
            self.dual_payment_purpose()
        } else {
            86
        };
        self.derive_public_key(purpose, index)
    }

    fn derive_public_key(&self, purpose: u32, index: u32) -> Result<String, String> {
        let account = self.active_derivation_account();
        let effective_index = self.key_index(index);
        self.derive_public_key_internal(
            purpose,
            self.vault_wallet.network(),
            account,
            effective_index,
        )
    }

    fn derive_private_key(
        &self,
        purpose: u32,
        chain: u32,
        index: u32,
    ) -> Result<bitcoin::secp256k1::SecretKey, String> {
        let account = self.active_derivation_account();
        let effective_index = self.key_index(index);
        self.derive_private_key_internal(purpose, account, chain, effective_index)
    }

    pub(crate) fn derive_private_key_internal(
        &self,
        purpose: u32,
        account: u32,
        chain: u32,
        index: u32,
    ) -> Result<bitcoin::secp256k1::SecretKey, String> {
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();

        match &self.kind {
            WalletKind::Seed { master_xprv } => {
                let network = self.vault_wallet.network();
                let coin_type = u32::from(network != Network::Bitcoin);

                let derivation_path = [
                    // SECURITY: return an error instead of panicking if a derivation index
                    // exceeds the BIP-32 hardened/normal bound (2^31). A dynamic/untrusted
                    // index would otherwise abort the WASM runtime (DoS).
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(purpose)
                        .map_err(|e| format!("Invalid purpose index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(coin_type)
                        .map_err(|e| format!("Invalid coin_type index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_hardened_idx(account)
                        .map_err(|e| format!("Invalid account index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_normal_idx(chain)
                        .map_err(|e| format!("Invalid chain index: {e}"))?,
                    bdk_wallet::bitcoin::bip32::ChildNumber::from_normal_idx(index)
                        .map_err(|e| format!("Invalid index: {e}"))?,
                ];

                let child_xprv = master_xprv
                    .derive_priv(&secp, &derivation_path)
                    .map_err(|e| format!("Key derivation failed: {e}"))?;

                Ok(child_xprv.private_key)
            }
            _ => Err("Private key derivation not supported for this wallet kind".to_string()),
        }
    }

    /// True when `script` contains a data push of exactly `key`'s 32-byte
    /// x-only serialization. A tapscript that never pushes our key cannot
    /// require our signature, so signing it would be blind signing.
    fn tapscript_pushes_x_only_key(
        script: &bitcoin::Script,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        let needle = key.serialize();
        script.instructions().flatten().any(|instruction| {
            matches!(instruction, bitcoin::script::Instruction::PushBytes(bytes)
                if bytes.as_bytes() == needle)
        })
    }

    /// True when `script` carries an ordinals envelope (`OP_FALSE OP_IF "ord"`).
    /// This is the signature of a genuine inscription-reveal tapscript.
    fn tapscript_has_ord_envelope(script: &bitcoin::Script) -> bool {
        const ENVELOPE_MARKER: [u8; 6] = [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64];
        script
            .as_bytes()
            .windows(ENVELOPE_MARKER.len())
            .any(|window| window == ENVELOPE_MARKER)
    }

    /// Extract the taproot output key committed to by a P2TR scriptPubKey.
    fn p2tr_output_key(
        script_pubkey: &bitcoin::Script,
    ) -> Option<bitcoin::secp256k1::XOnlyPublicKey> {
        if !script_pubkey.is_p2tr() {
            return None;
        }
        let bytes = script_pubkey.as_bytes();
        // P2TR spk is exactly OP_1 <32-byte push> — 34 bytes total.
        if bytes.len() != 34 {
            return None;
        }
        bitcoin::secp256k1::XOnlyPublicKey::from_slice(&bytes[2..34]).ok()
    }

    /// The (input, key, leaf) triples the reveal signer may sign. Read-only:
    /// the single-PSBT signer, the batch planner and the finalizer all use
    /// this one decision, so none of them can approve a leaf the others would
    /// refuse.
    ///
    /// SECURITY: an empty [0,0,0,0] origin fingerprint is chosen by whoever
    /// authored the PSBT and our reveal pubkey is public, so neither proves
    /// anything. Every leaf approved here must be cryptographically bound to
    /// the prevout being spent, or the signer is a blind-signing oracle that
    /// will sign an arbitrary tapscript against an arbitrary sighash.
    pub(crate) fn approved_inscription_leaves(
        &self,
        psbt: &Psbt,
        indices: Option<&[usize]>,
    ) -> Result<Vec<ApprovedRevealLeaf>, String> {
        use bitcoin::secp256k1::Secp256k1;

        let secp = Secp256k1::verification_only();
        let network = self.vault_wallet.network();

        let mut prevouts = Vec::with_capacity(psbt.unsigned_tx.input.len());
        for (i, input) in psbt.inputs.iter().enumerate() {
            let utxo = input
                .witness_utxo
                .as_ref()
                .or_else(|| {
                    input.non_witness_utxo.as_ref().and_then(|tx| {
                        tx.output
                            .get(psbt.unsigned_tx.input.get(i)?.previous_output.vout as usize)
                    })
                })
                .ok_or_else(|| format!("Missing witness_utxo for input #{i}"))?;
            prevouts.push(utxo.clone());
        }

        // Outpoints the wallet can actually see as its own. An inscription
        // commit that has not been broadcast yet will NOT be in here, which is
        // exactly why the ownership gate below also accepts a genuine
        // ordinals reveal envelope.
        let mut wallet_outpoints: std::collections::HashSet<bitcoin::OutPoint> =
            std::collections::HashSet::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            wallet_outpoints.insert(utxo.outpoint);
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                wallet_outpoints.insert(utxo.outpoint);
            }
        }

        let account = self.active_derivation_account();
        let effective_index = self.active_receive_index();
        let derived_pubkey_hex =
            self.derive_public_key_internal(86, network, account, effective_index)?;

        let mut approved = Vec::new();
        for (i, input) in psbt.inputs.iter().enumerate() {
            if indices.is_some_and(|allowed| !allowed.contains(&i)) {
                continue;
            }

            // The prevout must be taproot, and its output key is the anchor
            // every control block has to prove a commitment to.
            let Some(output_key) = Self::p2tr_output_key(&prevouts[i].script_pubkey) else {
                continue;
            };

            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            let outpoint_is_wallet_utxo = wallet_outpoints.contains(&outpoint);

            for (pubkey, (_, origin)) in &input.tap_key_origins {
                // Heuristic: reveal inputs use the reveal key directly in the
                // script path and carry an empty fingerprint in the PSBT origin.
                // This only selects candidates — it grants no authority.
                if *origin.0.as_bytes() != [0, 0, 0, 0] {
                    continue;
                }
                if pubkey.to_string() != derived_pubkey_hex {
                    continue;
                }

                for (control_block, (script, leaf_version)) in &input.tap_scripts {
                    // (a) The leaf must actually require our key. Signing a leaf
                    // that never pushes our pubkey is signing something we have
                    // not understood.
                    if !Self::tapscript_pushes_x_only_key(script, *pubkey) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} leaf does not push our key, skipping"
                        );
                        continue;
                    }

                    // (b) The control block must prove this leaf is really in
                    // the taptree committed to by the prevout's scriptPubKey.
                    // This is the check that makes the discarded control block
                    // load-bearing again.
                    if control_block.leaf_version != *leaf_version {
                        continue;
                    }
                    if !control_block.verify_taproot_commitment(&secp, output_key, script) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} control block does not commit to the prevout, skipping"
                        );
                        continue;
                    }

                    // (c) Ownership. A confirmed wallet UTXO proves it outright;
                    // an un-broadcast commit does not appear in list_unspent, so
                    // accept only a real ordinals reveal envelope — the flow
                    // this signer exists for. An owned internal key alone must
                    // not bypass classification for an arbitrary taptree.
                    let looks_like_reveal = Self::tapscript_has_ord_envelope(script);
                    if !(outpoint_is_wallet_utxo || looks_like_reveal) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} is not a wallet-owned or reveal-shaped input, skipping"
                        );
                        continue;
                    }

                    approved.push(ApprovedRevealLeaf {
                        input_index: i,
                        pubkey: *pubkey,
                        script: script.clone(),
                        leaf_version: *leaf_version,
                        control_block: control_block.clone(),
                    });
                }
            }
        }
        Ok(approved)
    }

    fn sign_inscription_script_paths(
        &self,
        psbt: &mut Psbt,
        indices: Option<&[usize]>,
    ) -> Result<(), String> {
        use bitcoin::secp256k1::{Message, Secp256k1};
        use bitcoin::sighash::{Prevouts, SighashCache};

        // Decide which (input, key, leaf) triples we are allowed to sign.
        // An input that already carries a signature is left alone.
        let approved: Vec<_> = self
            .approved_inscription_leaves(psbt, indices)?
            .into_iter()
            .filter(|leaf| {
                let input = &psbt.inputs[leaf.input_index];
                input.tap_key_sig.is_none() && input.tap_script_sigs.is_empty()
            })
            .collect();
        if approved.is_empty() {
            return Ok(());
        }

        let secp = Secp256k1::new();
        let prevouts: Vec<_> = (0..psbt.inputs.len())
            .map(|i| {
                Self::declared_prevout(psbt, i)
                    .cloned()
                    .ok_or_else(|| format!("Missing witness_utxo for input #{i}"))
            })
            .collect::<Result<_, _>>()?;
        let prevouts_all = Prevouts::All(&prevouts);

        // Sign the approved leaves.
        let priv_key = self.derive_private_key(86, 0, 0)?;
        let keypair = priv_key.keypair(&secp);
        let mut cache = SighashCache::new(&psbt.unsigned_tx);

        for leaf in &approved {
            let i = leaf.input_index;
            let leaf_hash =
                bitcoin::taproot::TapLeafHash::from_script(&leaf.script, leaf.leaf_version);

            let sighash_type = psbt.inputs[i]
                .sighash_type
                .unwrap_or(bitcoin::psbt::PsbtSighashType::from_u32(0)); // DEFAULT

            // Convert PsbtSighashType to TapSighashType
            let tap_sighash_type = match sighash_type.to_u32() {
                1 => bitcoin::sighash::TapSighashType::All,
                2 => bitcoin::sighash::TapSighashType::None,
                3 => bitcoin::sighash::TapSighashType::Single,
                0x81 => bitcoin::sighash::TapSighashType::AllPlusAnyoneCanPay,
                0x82 => bitcoin::sighash::TapSighashType::NonePlusAnyoneCanPay,
                0x83 => bitcoin::sighash::TapSighashType::SinglePlusAnyoneCanPay,
                _ => bitcoin::sighash::TapSighashType::Default,
            };

            let sighash = cache
                .taproot_script_spend_signature_hash(i, &prevouts_all, leaf_hash, tap_sighash_type)
                .map_err(|e| format!("Sighash calculation failed: {e}"))?;

            let msg = Message::from_digest(sighash.to_byte_array());
            let sig = secp.sign_schnorr(&msg, &keypair);

            let mut final_sig = sig.as_ref().to_vec();
            if tap_sighash_type != bitcoin::sighash::TapSighashType::Default {
                final_sig.push(tap_sighash_type as u8);
            }

            // SECURITY: avoid panic if the assembled taproot signature
            // is malformed; surface an error instead of aborting.
            let tap_sig = bitcoin::taproot::Signature::from_slice(&final_sig)
                .map_err(|e| format!("Invalid taproot signature: {e}"))?;
            psbt.inputs[i]
                .tap_script_sigs
                .insert((leaf.pubkey, leaf_hash), tap_sig);
        }

        Ok(())
    }

    /// True when `script` is exactly `<key> OP_CHECKSIG` followed by one or
    /// more ordinals envelopes (`OP_FALSE OP_IF <pushes> OP_ENDIF`). Our one
    /// signature is then the whole witness stack; any other leaf may need
    /// more than we know how to supply, so it is never finalized here.
    fn is_single_key_reveal_leaf(
        script: &bitcoin::Script,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        use bitcoin::opcodes::all::{OP_CHECKSIG, OP_ENDIF, OP_IF};
        use bitcoin::script::Instruction;
        let Ok(instructions) = script.instructions().collect::<Result<Vec<_>, _>>() else {
            return false;
        };
        let needle = key.serialize();
        let [Instruction::PushBytes(first), Instruction::Op(checksig), rest @ ..] =
            instructions.as_slice()
        else {
            return false;
        };
        if first.as_bytes() != needle || *checksig != OP_CHECKSIG || rest.is_empty() {
            return false;
        }
        let mut cursor = rest;
        while !cursor.is_empty() {
            let [Instruction::PushBytes(empty), Instruction::Op(op_if), tail @ ..] = cursor else {
                return false;
            };
            if !empty.is_empty() || *op_if != OP_IF {
                return false;
            }
            let Some(end) = tail
                .iter()
                .position(|instruction| *instruction == Instruction::Op(OP_ENDIF))
            else {
                return false;
            };
            if !tail[..end].iter().all(|instruction| match instruction {
                Instruction::PushBytes(_) => true,
                Instruction::Op(op) => matches!(
                    op.classify(bitcoin::opcodes::ClassifyContext::TapScript),
                    bitcoin::opcodes::Class::PushNum(_)
                ),
            }) {
                return false;
            }
            cursor = &tail[end + 1..];
        }
        true
    }

    /// Complete the witness of each selected reveal input this wallet signed:
    /// `[signature, leaf script, control block]` (BIP 341 script path). Only
    /// an approved single-key reveal leaf with exactly our one signature is
    /// finalized; anything else is left as it was signed.
    fn finalize_inscription_script_paths(
        &self,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        for leaf in self.approved_inscription_leaves(psbt, Some(indices))? {
            let input = &psbt.inputs[leaf.input_index];
            let leaf_hash =
                bitcoin::taproot::TapLeafHash::from_script(&leaf.script, leaf.leaf_version);
            let Some(signature) = input.tap_script_sigs.get(&(leaf.pubkey, leaf_hash)) else {
                continue;
            };
            if input.final_script_witness.is_some()
                || input.final_script_sig.is_some()
                || input.tap_scripts.len() != 1
                || input.tap_script_sigs.len() != 1
                || input.tap_key_sig.is_some()
                || !input.partial_sigs.is_empty()
                || leaf.leaf_version != bitcoin::taproot::LeafVersion::TapScript
                || !Self::is_single_key_reveal_leaf(&leaf.script, leaf.pubkey)
            {
                continue;
            }
            let witness = bitcoin::Witness::from_slice(&[
                signature.to_vec(),
                leaf.script.to_bytes(),
                leaf.control_block.serialize(),
            ]);
            let input = &mut psbt.inputs[leaf.input_index];
            // BIP 174 finalizer: keep the UTXO and unknown records, drop the
            // signing data the final witness now carries.
            *input = bitcoin::psbt::Input {
                non_witness_utxo: input.non_witness_utxo.take(),
                witness_utxo: input.witness_utxo.take(),
                final_script_witness: Some(witness),
                unknown: std::mem::take(&mut input.unknown),
                proprietary: std::mem::take(&mut input.proprietary),
                ..Default::default()
            };
        }
        Ok(())
    }

    /// Return recently revealed addresses for the given keychain.
    pub fn get_revealed_addresses(&self, keychain: KeychainKind) -> Vec<String> {
        let wallet = match keychain {
            KeychainKind::External | KeychainKind::Internal => &self.vault_wallet,
        };
        wallet
            .list_unused_addresses(keychain)
            .map(|info| info.address.to_string())
            .collect()
    }

    fn flexible_full_scan_request(
        wallet: &Wallet,
        _policy: ScanPolicy,
        now: u64,
    ) -> FullScanRequest<KeychainKind> {
        // Proper BIP-32 gap-limit scan. `start_full_scan_at` pre-loads each keychain's UNBOUNDED spk
        // iterator (via `spks_from_indexer`), so `client.full_scan(req, stop_gap, ..)` walks addresses
        // until `stop_gap` consecutive unused — essential for multi-address HD wallets like Sparrow
        // (a fresh address per receive). We use the explicit `start_time` variant to avoid the
        // std-time panic on wasm32-unknown-unknown.
        //
        // Do NOT call `spks_for_keychain` here: it REPLACES the unbounded iterator with a finite list,
        // which previously (with address_scan_depth=1) capped the scan to address index 0 — so only
        // funds on the first address were ever discovered.
        wallet.start_full_scan_at(now).build()
    }

    /// Full scan of a non-rotating profile: child zero of every branch plus any
    /// revealed children. The finite lists end the scan without an unused-gap
    /// walk; every listed script still gets the same fresh coverage reads.
    fn primary_scope_full_scan_request(wallet: &Wallet, now: u64) -> FullScanRequest<KeychainKind> {
        let mut request = wallet.start_full_scan_at(now);
        let keychains: Vec<KeychainKind> =
            wallet.keychains().map(|(keychain, _)| keychain).collect();
        for keychain in keychains {
            let last = wallet.derivation_index(keychain).unwrap_or(0);
            let spks: Vec<_> = (0..=last)
                .map(|index| (index, wallet.peek_address(keychain, index).script_pubkey()))
                .collect();
            request = request.spks_for_keychain(keychain, spks);
        }
        request.build()
    }

    /// Build an incremental sync request over the wallet's already-revealed spks. Much cheaper than a
    /// full scan (it doesn't walk the gap), so it's the default for routine syncs. Uses the explicit
    /// `start_time` variant to avoid the std-time panic on wasm32-unknown-unknown.
    fn flexible_sync_request(wallet: &Wallet, now: u64) -> SyncRequest<(KeychainKind, u32)> {
        // BDK remains the owner of pending/confirmed state. Reconcile only
        // locally known pending and shallow-confirmed transactions, not every
        // historical payment. Deeper records remain in BDK for reorg recovery.
        let height = wallet.latest_checkpoint().height();
        let monitored = wallet
            .transactions()
            .filter_map(|tx| {
                let track = match tx.chain_position {
                    bdk_chain::ChainPosition::Unconfirmed { .. } => true,
                    bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                        height.saturating_sub(anchor.block_id.height) < 5
                    }
                };
                track.then_some(tx.tx_node.txid)
            })
            .collect::<Vec<_>>();
        wallet
            .start_sync_with_revealed_spks_at(now)
            .txids(monitored)
            .build()
    }
}

/// Builder for constructing a `ZincWallet` from identity, network, and options.
impl WalletBuilder {
    /// Create a new builder for the specified network.
    #[must_use]
    pub fn new(network: Network) -> Self {
        Self {
            network,
            kind: None,
            mode: ProfileMode::Seed,
            scheme: AddressScheme::Unified,
            derivation_mode: DerivationMode::Account,
            payment_address_type: PaymentAddressType::NativeSegwit,
            persistence: None,
            account_index: 0,
            scan_policy: ScanPolicy::default(),
            custom_layout: None,
        }
    }

    /// Shortcut for creating a builder from a mnemonic phrase.
    pub fn from_mnemonic(network: Network, mnemonic: &ZincMnemonic) -> Self {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(network, seed.as_ref()).expect("valid seed");
        Self::new(network).kind(WalletKind::Seed { master_xprv })
    }

    /// Shortcut for creating a builder from a seed (used by discovery).
    pub fn from_seed(network: Network, seed: Seed64) -> Self {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let master_xprv = Xpriv::new_master(network, seed.as_ref()).expect("valid seed");
        Self::new(network).kind(WalletKind::Seed { master_xprv })
    }

    /// Shortcut for creating a builder for watch-only profiles.
    pub fn from_watch_only(network: Network) -> Self {
        Self::new(network).mode(ProfileMode::Watch)
    }

    /// Set the watch address for single-address watch profiles.
    pub fn with_watch_address(mut self, address: &str) -> Result<Self, String> {
        let addr = address
            .parse::<Address<NetworkUnchecked>>()
            .map_err(|e| format!("Invalid address: {e}"))?
            .require_network(self.network)
            .map_err(|e| format!("Network mismatch: {e}"))?;

        if addr.address_type() != Some(AddressType::P2tr) {
            return Err(
                "Address watch mode currently supports taproot (bc1p/tb1p/bcrt1p) addresses only"
                    .to_string(),
            );
        }

        self.kind = Some(WalletKind::WatchAddress(addr));
        Ok(self)
    }

    /// Adopt a discovered derivation layout: descriptors come from the
    /// layout's branches instead of the default BIP-86/84 pair, and scheme /
    /// derivation mode / payment address type are forced to what the layout
    /// implies. Seed wallets only — a layout describes how a seed was used.
    pub fn with_layout(mut self, layout: crate::layout::LayoutSpec) -> Result<Self, String> {
        layout.validate()?;
        self.derivation_mode = layout.derivation_mode;
        self.scheme = if layout.payment.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        };
        if let Some(payment_type) = layout.implied_payment_address_type() {
            self.payment_address_type = payment_type;
        }
        self.custom_layout = Some(layout);
        Ok(self)
    }

    /// Set the account xpub for watch-only profiles.
    pub fn with_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let taproot_desc = format!("tr({parsed}/0/*)");
        let payment_desc = payment_descriptor_for_xpub(&parsed, self.payment_address_type, 0);
        self.kind = Some(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: taproot_desc,
            payment_external: Some(payment_desc),
        });
        Ok(self)
    }

    /// Set the explicit taproot account xpub for dual-account watch profiles.
    pub fn with_taproot_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let taproot_desc = format!("tr({parsed}/0/*)");

        let mut kind = self.kind.take().unwrap_or(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: String::new(),
            payment_external: None,
        });

        if let WalletKind::Hardware {
            ref mut taproot_external,
            ..
        } = kind
        {
            *taproot_external = taproot_desc;
        }

        self.kind = Some(kind);
        Ok(self)
    }

    /// Set the explicit payment account xpub for dual-account watch profiles.
    pub fn with_payment_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let payment_desc = payment_descriptor_for_xpub(&parsed, self.payment_address_type, 0);

        let mut kind = self.kind.take().unwrap_or(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: String::new(),
            payment_external: None,
        });

        if let WalletKind::Hardware {
            ref mut payment_external,
            ..
        } = kind
        {
            *payment_external = Some(payment_desc);
        }

        self.kind = Some(kind);
        Ok(self)
    }

    /// Set the wallet's cryptographic identity.
    #[must_use]
    pub fn kind(mut self, kind: WalletKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Set the operational mode (`seed` vs `watch`).
    #[must_use]
    pub fn mode(mut self, mode: ProfileMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the address scheme (`unified` vs `dual`).
    #[must_use]
    pub fn with_scheme(mut self, scheme: AddressScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Set the account derivation mode (`account` vs `index`).
    #[must_use]
    pub fn with_derivation_mode(mut self, mode: DerivationMode) -> Self {
        self.derivation_mode = mode;
        self
    }

    /// Set the payment address type for dual-scheme wallets.
    #[must_use]
    pub fn with_payment_address_type(mut self, address_type: PaymentAddressType) -> Self {
        self.payment_address_type = address_type;
        self
    }

    /// Set the account index to use for derivation.
    #[must_use]
    pub fn with_account_index(mut self, index: u32) -> Self {
        self.account_index = index;
        self
    }

    /// Set the scan policy for address discovery.
    #[must_use]
    pub fn scan_policy(mut self, policy: ScanPolicy) -> Self {
        self.scan_policy = policy;
        self
    }

    /// Set the persistence snapshot to load.
    pub fn with_persistence(mut self, persistence_json: &str) -> Result<Self, String> {
        let persistence: ZincPersistence = serde_json::from_str(persistence_json)
            .map_err(|e| format!("Failed to parse persistence JSON: {e}"))?;
        self.persistence = Some(persistence);
        Ok(self)
    }

    /// Set the persistence snapshot to load directly.
    #[must_use]
    pub fn persistence(mut self, persistence: ZincPersistence) -> Self {
        self.persistence = Some(persistence);
        self
    }

    /// Build the `ZincWallet` instance.
    pub fn build(self) -> Result<ZincWallet, String> {
        let kind = self
            .kind
            .ok_or_else(|| "Wallet identity must be set".to_string())?;

        let mut scheme = self.scheme;
        if matches!(kind, WalletKind::WatchAddress(_)) {
            if scheme == AddressScheme::Dual {
                return Err("Address watch profiles support unified scheme only".to_string());
            }
            scheme = AddressScheme::Unified;
        }

        let derivation_account = match self.derivation_mode {
            DerivationMode::Account => self.account_index,
            DerivationMode::Index => 0,
        };

        let signing_layout = matches!(&kind, WalletKind::Seed { .. }).then(|| {
            self.custom_layout.unwrap_or_else(|| {
                standard_signing_layout(scheme, self.derivation_mode, self.payment_address_type)
            })
        });

        let fixed_index =
            (self.derivation_mode == DerivationMode::Index).then_some(self.account_index);
        let (vault_ext, vault_int, payment_ext, payment_int) = match &self.custom_layout {
            Some(layout) => {
                let WalletKind::Seed { master_xprv } = &kind else {
                    return Err("Custom layouts are only supported for seed wallets".to_string());
                };
                let coin_type = u32::from(self.network != Network::Bitcoin);
                let vault_path = Zeroizing::new(format!(
                    "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
                    layout.vault.purpose
                ));
                let vault_ext = public_descriptor_from_secret(
                    Zeroizing::new(layout.vault.script.descriptor_at(
                        vault_path.as_str(),
                        0,
                        fixed_index,
                    )),
                    self.network,
                )?;
                let vault_int = public_descriptor_from_secret(
                    Zeroizing::new(layout.vault.script.descriptor_at(
                        vault_path.as_str(),
                        1,
                        fixed_index,
                    )),
                    self.network,
                )?;
                let (payment_ext, payment_int) = match &layout.payment {
                    Some(branch) => {
                        let path = Zeroizing::new(format!(
                            "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
                            branch.purpose
                        ));
                        (
                            Some(public_descriptor_from_secret(
                                Zeroizing::new(branch.script.descriptor_at(
                                    path.as_str(),
                                    0,
                                    fixed_index,
                                )),
                                self.network,
                            )?),
                            Some(public_descriptor_from_secret(
                                Zeroizing::new(branch.script.descriptor_at(
                                    path.as_str(),
                                    1,
                                    fixed_index,
                                )),
                                self.network,
                            )?),
                        )
                    }
                    None => (None, None),
                };
                (vault_ext, vault_int, payment_ext, payment_int)
            }
            None => kind.derive_descriptors(
                scheme,
                self.payment_address_type,
                self.network,
                derivation_account,
                fixed_index,
            )?,
        };

        if matches!(&kind, WalletKind::Hardware { .. }) {
            validate_public_hardware_descriptors(
                &vault_ext,
                &vault_int,
                payment_ext.as_deref(),
                payment_int.as_deref(),
            )?;
        }

        // 1. Vault (Taproot) wallet
        let (vault_wallet, loaded_vault_changeset) = if let Some(p) = &self.persistence {
            if let Some(changeset) = &p.taproot {
                let mut loader =
                    Wallet::load().descriptor(KeychainKind::External, Some(vault_ext.clone()));

                if !matches!(kind, WalletKind::WatchAddress(_)) {
                    loader = loader.descriptor(KeychainKind::Internal, Some(vault_int.clone()));
                }

                let res = loader.load_wallet_no_persist(changeset.clone());

                if let Ok(Some(w)) = res {
                    (w, changeset.clone())
                } else {
                    let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                        Wallet::create_single(vault_ext)
                    } else {
                        Wallet::create(vault_ext, vault_int)
                    };
                    let w = creator
                        .network(self.network)
                        .create_wallet_no_persist()
                        .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
                    (w, bdk_wallet::ChangeSet::default())
                }
            } else {
                let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                    Wallet::create_single(vault_ext)
                } else {
                    Wallet::create(vault_ext, vault_int)
                };
                let w = creator
                    .network(self.network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
                (w, bdk_wallet::ChangeSet::default())
            }
        } else {
            let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                Wallet::create_single(vault_ext)
            } else {
                Wallet::create(vault_ext, vault_int)
            };
            let w = creator
                .network(self.network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
            (w, bdk_wallet::ChangeSet::default())
        };

        // 2. Payment wallet (optional, for dual-scheme)
        let (payment_wallet, loaded_payment_changeset) =
            if let (Some(pay_ext), Some(pay_int)) = (payment_ext, payment_int) {
                let (wallet, changeset) = if let Some(p) = &self.persistence {
                    if let Some(changeset) = &p.payment {
                        let res = Wallet::load()
                            .descriptor(KeychainKind::External, Some(pay_ext.clone()))
                            .descriptor(KeychainKind::Internal, Some(pay_int.clone()))
                            .load_wallet_no_persist(changeset.clone());

                        if let Ok(Some(w)) = res {
                            (w, Some(changeset.clone()))
                        } else {
                            let w = Wallet::create(pay_ext, pay_int)
                                .network(self.network)
                                .create_wallet_no_persist()
                                .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                            (w, None)
                        }
                    } else {
                        let w = Wallet::create(pay_ext, pay_int)
                            .network(self.network)
                            .create_wallet_no_persist()
                            .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                        (w, None)
                    }
                } else {
                    let w = Wallet::create(pay_ext, pay_int)
                        .network(self.network)
                        .create_wallet_no_persist()
                        .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                    (w, None)
                };
                (Some(wallet), changeset)
            } else {
                (None, None)
            };

        let mut wallet = ZincWallet {
            activity_pager: None,
            activity_serial: 0,
            activity_first_page: None,
            activity_pages: std::collections::BTreeMap::new(),
            current_state: None,
            idle_refresh: Default::default(),
            sale_reviews: Default::default(),
            authorization_reviews: Default::default(),
            purchase_reviews: Default::default(),
            generic_reviews: Default::default(),
            generic_review_captures: Default::default(),
            dapp_read_generation: 0,
            vault_wallet,
            payment_wallet,
            scheme: self.scheme,
            derivation_mode: self.derivation_mode,
            payment_address_type: self.payment_address_type,
            loaded_vault_changeset,
            loaded_payment_changeset,
            account_index: self.account_index,
            mode: self.mode,
            scan_policy: self.scan_policy,
            primary_address_scope: false,
            inscribed_utxos: std::collections::HashSet::default(),
            rare_sat_outpoints: std::collections::HashMap::new(),
            inscriptions: Vec::new(),
            rune_balances: Vec::new(),
            outpoint_runes: std::collections::HashMap::new(),
            rune_info_cache: std::collections::HashMap::new(),
            ordinals_verified: false,
            ordinals_metadata_complete: false,
            chain_state_generation: 0,
            wallet_data_generation: 0,
            asset_data_generation: 0,
            chain_observed_at_unix: None,
            ordinals_verified_generation: None,
            ordinals_observed_at_unix: None,
            classified_outpoints: std::collections::HashSet::new(),
            cancellation_input_assets: None,
            cancellation_target: None,
            kind,
            signing_layout,
            is_syncing: false,
            sync_latch_started_at_ms: 0.0,
            account_generation: 0,
            force_next_full: false,
        };
        wallet.ensure_primary_spks_revealed();
        wallet.restore_current_state(self.persistence.and_then(|p| p.current_state));
        Ok(wallet)
    }

    /// Build a hardware wallet profile from public descriptors.
    pub fn build_hardware(
        self,
        fingerprint_hex: &str,
        taproot_external_desc: String,
        taproot_internal_desc: String,
        payment_external_desc: Option<String>,
        payment_internal_desc: Option<String>,
    ) -> Result<ZincWallet, String> {
        let fingerprint_vec =
            hex::decode(fingerprint_hex).map_err(|e| format!("Invalid fingerprint hex: {e}"))?;
        let fingerprint: [u8; 4] = fingerprint_vec
            .try_into()
            .map_err(|_| "Fingerprint must be 4 bytes".to_string())?;

        let network = self.network;
        let account_index = self.account_index;
        let persistence = self.persistence;

        validate_public_hardware_descriptors(
            &taproot_external_desc,
            &taproot_internal_desc,
            payment_external_desc.as_deref(),
            payment_internal_desc.as_deref(),
        )?;

        let scheme = if payment_external_desc.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        };

        // 1. Vault (Taproot) wallet from public descriptors
        let (vault_wallet, loaded_vault_changeset) = if let Some(p) = &persistence {
            if let Some(changeset) = &p.taproot {
                let res = Wallet::load()
                    .descriptor(KeychainKind::External, Some(taproot_external_desc.clone()))
                    .descriptor(KeychainKind::Internal, Some(taproot_internal_desc.clone()))
                    .load_wallet_no_persist(changeset.clone());

                if let Ok(Some(w)) = res {
                    (w, changeset.clone())
                } else {
                    let w = Wallet::create(
                        taproot_external_desc.clone(),
                        taproot_internal_desc.clone(),
                    )
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create taproot wallet from descriptor: {e}"))?;
                    (w, bdk_wallet::ChangeSet::default())
                }
            } else {
                let w =
                    Wallet::create(taproot_external_desc.clone(), taproot_internal_desc.clone())
                        .network(network)
                        .create_wallet_no_persist()
                        .map_err(|e| {
                            format!("Failed to create taproot wallet from descriptor: {e}")
                        })?;
                (w, bdk_wallet::ChangeSet::default())
            }
        } else {
            let w = Wallet::create(taproot_external_desc.clone(), taproot_internal_desc.clone())
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to create taproot wallet from descriptor: {e}"))?;
            (w, bdk_wallet::ChangeSet::default())
        };

        // 2. Payment wallet (optional, for dual-scheme)
        let (payment_wallet, loaded_payment_changeset) = if let (Some(pay_ext), Some(pay_int)) =
            (&payment_external_desc, &payment_internal_desc)
        {
            let (wallet, changeset) = if let Some(p) = &persistence {
                if let Some(changeset) = &p.payment {
                    let res = Wallet::load()
                        .descriptor(KeychainKind::External, Some(pay_ext.clone()))
                        .descriptor(KeychainKind::Internal, Some(pay_int.clone()))
                        .load_wallet_no_persist(changeset.clone());

                    if let Ok(Some(w)) = res {
                        (w, Some(changeset.clone()))
                    } else {
                        let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                            .network(network)
                            .create_wallet_no_persist()
                            .map_err(|e| {
                                format!("Failed to create payment wallet from descriptor: {e}")
                            })?;
                        (w, None)
                    }
                } else {
                    let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                        .network(network)
                        .create_wallet_no_persist()
                        .map_err(|e| {
                            format!("Failed to create payment wallet from descriptor: {e}")
                        })?;
                    (w, None)
                }
            } else {
                let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create payment wallet from descriptor: {e}"))?;
                (w, None)
            };
            (Some(wallet), changeset)
        } else {
            (None, None)
        };

        let mut wallet = ZincWallet {
            activity_pager: None,
            activity_serial: 0,
            activity_first_page: None,
            activity_pages: std::collections::BTreeMap::new(),
            current_state: None,
            idle_refresh: Default::default(),
            sale_reviews: Default::default(),
            authorization_reviews: Default::default(),
            purchase_reviews: Default::default(),
            generic_reviews: Default::default(),
            generic_review_captures: Default::default(),
            dapp_read_generation: 0,
            vault_wallet,
            payment_wallet,
            scheme,
            derivation_mode: self.derivation_mode,
            payment_address_type: self.payment_address_type,
            loaded_vault_changeset,
            loaded_payment_changeset,
            account_index,
            mode: ProfileMode::Watch,
            scan_policy: self.scan_policy,
            primary_address_scope: false,
            inscribed_utxos: std::collections::HashSet::default(),
            rare_sat_outpoints: std::collections::HashMap::new(),
            inscriptions: Vec::new(),
            rune_balances: Vec::new(),
            outpoint_runes: std::collections::HashMap::new(),
            rune_info_cache: std::collections::HashMap::new(),
            ordinals_verified: false,
            ordinals_metadata_complete: false,
            chain_state_generation: 0,
            wallet_data_generation: 0,
            asset_data_generation: 0,
            chain_observed_at_unix: None,
            ordinals_verified_generation: None,
            ordinals_observed_at_unix: None,
            classified_outpoints: std::collections::HashSet::new(),
            cancellation_input_assets: None,
            cancellation_target: None,
            kind: WalletKind::Hardware {
                fingerprint,
                taproot_external: taproot_external_desc,
                payment_external: payment_external_desc,
            },
            signing_layout: None,
            is_syncing: false,
            sync_latch_started_at_ms: 0.0,
            account_generation: 0,
            force_next_full: false,
        };
        wallet.ensure_primary_spks_revealed();
        wallet.restore_current_state(persistence.and_then(|p| p.current_state));
        Ok(wallet)
    }
}

/// Serializable persistence snapshot for taproot/payment wallet changesets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZincPersistence {
    /// Current-output cache; old full-history persistence has no such filter.
    #[serde(default)]
    pub current_state: Option<crate::current_state::CurrentStateSnapshot>,
    /// Merged changeset for the taproot wallet.
    pub taproot: Option<bdk_wallet::ChangeSet>,
    /// Merged changeset for the optional payment wallet.
    pub payment: Option<bdk_wallet::ChangeSet>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "tests/address_ownership.rs"]
mod address_ownership_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use bitcoin::Network;

    #[test]
    fn test_seed64_debug_redacts_bytes() {
        let seed = Seed64::from_array([0x42; 64]);
        assert_eq!(format!("{seed:?}"), "Seed64([REDACTED])");
    }

    #[test]
    fn test_wallet_kind_debug_redacts_master_xprv() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
        let kind = WalletKind::Seed { master_xprv };
        assert!(format!("{kind:?}").contains("master_xprv: \"[REDACTED]\""));
    }

    #[test]
    fn asset_data_generation_tracks_only_material_complete_ord_publications() {
        let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([0x31; 64]))
            .build()
            .expect("wallet");
        let chain_generation = wallet.chain_state_generation();
        let initial_generation = wallet.asset_data_generation();

        let apply = |wallet: &mut ZincWallet, rune_balances| {
            wallet
                .apply_complete_verified_ordinals_update_with_rare_sats(
                    Vec::new(),
                    std::collections::HashSet::new(),
                    rune_balances,
                    std::collections::HashMap::new(),
                    std::collections::HashMap::new(),
                    std::collections::HashMap::new(),
                    std::collections::HashSet::new(),
                    chain_generation,
                )
                .expect("matching Ord snapshot")
        };

        apply(&mut wallet, Vec::new());
        let verified_generation = wallet.asset_data_generation();
        assert_eq!(verified_generation, initial_generation.wrapping_add(1));

        apply(&mut wallet, Vec::new());
        assert_eq!(
            wallet.asset_data_generation(),
            verified_generation,
            "an identical verified refresh must not republish assets"
        );

        apply(
            &mut wallet,
            vec![crate::ordinals::types::RuneBalance {
                rune: "TEST•RUNE".to_string(),
                amount: "1".to_string(),
                divisibility: Some(0),
                symbol: None,
                id: Some("1:0".to_string()),
            }],
        );
        assert_eq!(
            wallet.asset_data_generation(),
            verified_generation.wrapping_add(1),
            "same-chain metadata corrections must republish assets"
        );
    }

    #[test]
    fn hardware_debug_redacts_descriptor_material() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let xprv = Xpriv::new_master(Network::Signet, &[0x42; 32]).unwrap();
        let descriptor = format!("tr({xprv}/86'/1'/0'/0/*)");
        let kind = WalletKind::Hardware {
            fingerprint: [0; 4],
            taproot_external: descriptor.clone(),
            payment_external: None,
        };

        let debug = format!("{kind:?}");
        assert!(!debug.contains(&xprv.to_string()));
        assert!(!debug.contains(&descriptor));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn hardware_builders_reject_private_descriptors_and_accept_public_descriptors() {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;

        let secp = Secp256k1::new();
        let xprv = Xpriv::new_master(Network::Signet, &[0x24; 32]).unwrap();
        let xpub = Xpub::from_priv(&secp, &xprv);
        let private_external = format!("tr({xprv}/86'/1'/0'/0/*)");
        let private_internal = format!("tr({xprv}/86'/1'/0'/1/*)");

        let error = WalletBuilder::new(Network::Signet)
            .build_hardware(
                "00000000",
                private_external.clone(),
                private_internal.clone(),
                None,
                None,
            )
            .err()
            .expect("hardware builder must reject private descriptors");
        assert!(error.contains("public keys only"));
        assert!(!error.contains(&xprv.to_string()));

        let direct_error = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Hardware {
                fingerprint: [0; 4],
                taproot_external: private_external,
                payment_external: None,
            })
            .build()
            .err()
            .expect("generic builder must not bypass public-only validation");
        assert!(direct_error.contains("public keys only"));
        assert!(!direct_error.contains(&xprv.to_string()));

        let public_external = format!("tr({xpub}/0/*)");
        let public_internal = format!("tr({xpub}/1/*)");
        let wif = bitcoin::PrivateKey::new(xprv.private_key, Network::Signet).to_wif();
        let payment_error = WalletBuilder::new(Network::Signet)
            .build_hardware(
                "00000000",
                public_external.clone(),
                public_internal.clone(),
                Some(format!("wpkh({wif})")),
                Some(format!("wpkh({wif})")),
            )
            .err()
            .expect("private payment descriptors must also be rejected");
        assert!(payment_error.contains("public keys only"));
        assert!(!payment_error.contains(&wif));

        WalletBuilder::new(Network::Signet)
            .build_hardware("00000000", public_external, public_internal, None, None)
            .expect("public hardware descriptors remain supported");
    }

    #[test]
    fn test_builder_basic() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");

        let wallet = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Seed { master_xprv })
            .build()
            .unwrap();

        assert_eq!(wallet.vault_wallet.network(), Network::Signet);
        assert!(wallet.is_unified());
    }

    #[test]
    fn flexible_full_scan_request_uses_explicit_start_time() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
        let wallet = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Seed { master_xprv })
            .build()
            .unwrap();

        let explicit_start = 1_777_777_777_u64;
        let req = ZincWallet::flexible_full_scan_request(
            &wallet.vault_wallet,
            ScanPolicy::default(),
            explicit_start,
        );
        assert_eq!(req.start_time(), explicit_start);
    }

    #[test]
    fn sync_latch_blocks_live_sync_and_takes_over_stale_one() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
        let mut wallet = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Seed { master_xprv })
            .build()
            .unwrap();

        let t0 = 1_000.0;
        assert!(wallet.try_begin_sync(t0));
        assert!(wallet.is_syncing());

        // A live latch (younger than the stale threshold) blocks a second sync.
        assert!(!wallet.try_begin_sync(t0 + SYNC_LATCH_STALE_MS - 1.0));

        // A latch past the stale threshold is treated as abandoned and taken over.
        assert!(wallet.try_begin_sync(t0 + SYNC_LATCH_STALE_MS));
        assert!(wallet.is_syncing());
    }

    #[test]
    fn account_switch_releases_sync_latch() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
        let mut wallet = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Seed { master_xprv })
            .build()
            .unwrap();

        assert!(wallet.try_begin_sync(1_000.0));
        let generation_before = wallet.account_generation();

        wallet.reset_sync_state().expect("reset succeeds");

        assert!(!wallet.is_syncing());
        assert_eq!(wallet.account_generation(), generation_before + 1);
    }

    #[test]
    fn retiring_inflight_sync_invalidates_late_apply_and_releases_latch() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let mnemonic = ZincMnemonic::generate(12).unwrap();
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
        let mut wallet = WalletBuilder::new(Network::Signet)
            .kind(WalletKind::Seed { master_xprv })
            .build()
            .unwrap();

        assert!(wallet.try_begin_sync(1_000.0));
        let generation_before = wallet.account_generation();
        wallet.retire_inflight_sync();

        assert_eq!(wallet.account_generation(), generation_before + 1);
        assert!(!wallet.is_syncing());
        assert!(wallet.try_begin_sync(1_001.0));
    }

    #[tokio::test]
    async fn configured_esplora_client_revalidates_chain_reads() {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let client = configured_esplora_client(&server.url()).expect("client");
        let first = server
            .mock("GET", "/blocks/tip/height")
            .match_header("cache-control", "no-cache")
            .with_header("cache-control", "public, max-age=3600")
            .with_body("100")
            .expect(1)
            .create_async()
            .await;
        assert_eq!(client.get_height().await.unwrap(), 100);
        first.assert_async().await;
        first.remove_async().await;
        let changed = server
            .mock("GET", "/blocks/tip/height")
            .match_header("cache-control", "no-cache")
            .with_header("cache-control", "public, max-age=3600")
            .with_body("101")
            .expect(1)
            .create_async()
            .await;
        assert_eq!(client.get_height().await.unwrap(), 101);
        changed.assert_async().await;
    }

    #[tokio::test]
    async fn configured_esplora_client_never_hides_http_retries() {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let tip = server
            .mock("GET", "/blocks/tip/height")
            .with_status(503)
            .with_body("not ready")
            .expect(1)
            .create_async()
            .await;

        assert!(!ZincWallet::check_connection(&server.url()).await);
        tip.assert_async().await;
    }

    #[tokio::test]
    async fn duplicate_esplora_broadcast_returns_the_local_txid() {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let broadcast = server
            .mock("POST", "/tx")
            .with_status(400)
            .with_body("txn-already-known")
            .expect(1)
            .create_async()
            .await;
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .expect("client");
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let expected_txid = tx.compute_txid();

        assert_eq!(
            broadcast_esplora_transaction(&client, &tx).await,
            Ok(expected_txid)
        );
        broadcast.assert_async().await;
    }

    #[tokio::test]
    async fn ambiguous_esplora_broadcast_reconciles_by_exact_txid_without_rebroadcast() {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let expected_txid = tx.compute_txid();
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let broadcast = server
            .mock("POST", "/tx")
            .with_status(503)
            .with_body("temporarily unavailable")
            .expect(1)
            .create_async()
            .await;
        let lookup = server
            .mock("GET", format!("/tx/{expected_txid}/raw").as_str())
            .with_status(200)
            .with_body(bitcoin::consensus::serialize(&tx))
            .expect(1)
            .create_async()
            .await;
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .expect("client");

        assert_eq!(
            broadcast_esplora_transaction(&client, &tx).await,
            Ok(expected_txid)
        );
        broadcast.assert_async().await;
        lookup.assert_async().await;
    }
}
