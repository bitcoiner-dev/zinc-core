//! Atomic standard-policy device batches. Approval and chain facts come from
//! the original request, never from a returned device PSBT or prepared envelope.
use crate::external_signing::{
    ExternalSignerCapabilitiesV2, ExternalSigningInputTypeV1, PrepareExternalSigningErrorV2,
    PreparedExternalSigningRequestV2,
};
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtBatchSigningPlanV1, SignedPsbtEntryV1};
use crate::ZincWallet;
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_DEVICE_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_RESULT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedExternalPsbtBatchEntryV1 {
    pub id: String,
    pub request: PreparedExternalSigningRequestV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedExternalPsbtBatchV1 {
    pub schema_version: u16,
    pub plan: PsbtBatchSigningPlanV1,
    pub entries: Vec<PreparedExternalPsbtBatchEntryV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalPsbtBatchEntryReturnV1 {
    pub id: String,
    pub signed_passes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrepareExternalPsbtBatchErrorV1 {
    ReviewRejected {
        message: String,
    },
    EntryRejected {
        entry_id: String,
        reason: Box<PrepareExternalSigningErrorV2>,
    },
    ResourceLimit,
}

impl fmt::Display for PrepareExternalPsbtBatchErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReviewRejected { message } => write!(f, "Batch review rejected: {message}"),
            Self::EntryRejected { entry_id, reason } => {
                write!(f, "Batch entry {entry_id} rejected: {reason}")
            }
            Self::ResourceLimit => f.write_str("Device batch exceeds resource limit"),
        }
    }
}

impl std::error::Error for PrepareExternalPsbtBatchErrorV1 {}

impl ZincWallet {
    /// Preflight and capability-check every standard/purchase entry before any
    /// device interaction. Exact sale/script policies require their own producer.
    pub fn prepare_external_psbt_batch_signing_request(
        &self,
        request: &PsbtBatchRequestV1,
        capabilities: &ExternalSignerCapabilitiesV2,
    ) -> Result<PreparedExternalPsbtBatchV1, PrepareExternalPsbtBatchErrorV1> {
        use PrepareExternalPsbtBatchErrorV1::{EntryRejected, ResourceLimit, ReviewRejected};
        if request.review.is_none() {
            return Err(ReviewRejected {
                message: "signing.review_required".into(),
            });
        }
        let plan = self
            .preflight_external_psbt_batch_plan(request)
            .map_err(|message| ReviewRejected { message })?;
        let mut entries = Vec::with_capacity(request.entries.len());
        let mut bytes = 0usize;
        for (entry, reviewed) in request.entries.iter().zip(&plan.entries) {
            let reject = |reason| EntryRejected {
                entry_id: entry.id.clone(),
                reason: Box::new(reason),
            };
            // A verified sale is not ordinary-transfer permission. Never pass
            // it to the generic producer to evade the qualified sale policy.
            if entry.sale.is_some() {
                return Err(reject(PrepareExternalSigningErrorV2::RequirementsInvalid {
                    message: "signing.external_sale_policy_unqualified".into(),
                }));
            }
            let options = entry.effective_options().map_err(|message| {
                reject(PrepareExternalSigningErrorV2::PreparationFailed { message })
            })?;
            let canonical = if entry.purchase.is_some() {
                self.external_purchase_psbt(entry).map_err(|message| {
                    reject(PrepareExternalSigningErrorV2::PreparationFailed { message })
                })?
            } else {
                self.external_generic_psbt(entry).map_err(|message| {
                    reject(PrepareExternalSigningErrorV2::PreparationFailed { message })
                })?
            };
            let prepared = self
                .prepare_external_signing_request(&canonical, Some(options), capabilities)
                .map_err(reject)?;
            // Both plans are Core-derived, but their shared authority must be
            // explicit before a host sends the SDK copies to a device.
            if prepared.operation_plan.finalize != reviewed.finalize
                || prepared.operation_plan.requires_policy_registration
                || prepared.operation_plan.operations.len() != reviewed.operations.len()
                || prepared
                    .operation_plan
                    .operations
                    .iter()
                    .zip(&reviewed.operations)
                    .any(|(actual, wanted)| {
                        let kind = match actual.input_type {
                            ExternalSigningInputTypeV1::P2trKeyPath => "p2tr-key-path",
                            ExternalSigningInputTypeV1::P2pkh
                            | ExternalSigningInputTypeV1::P2sh
                            | ExternalSigningInputTypeV1::P2wpkh => "ecdsa-key",
                            _ => return true,
                        };
                        actual.input_index != wanted.input_index
                            || actual.public_key_hex != wanted.public_key
                            || actual.derivation.path != wanted.derivation_path
                            || actual.sighash_type != u32::from(wanted.sighash)
                            || kind != wanted.kind
                            || wanted.leaf_hash.is_some()
                            || wanted.key_form.is_some()
                    })
            {
                return Err(reject(PrepareExternalSigningErrorV2::RequirementsInvalid {
                    message: "signing.external_review_operation_mismatch".into(),
                }));
            }
            bytes = bytes
                .checked_add(
                    serde_json::to_vec(&prepared)
                        .map_err(|_| ResourceLimit)?
                        .len(),
                )
                .filter(|bytes| *bytes <= MAX_DEVICE_BATCH_BYTES)
                .ok_or(ResourceLimit)?;
            entries.push(PreparedExternalPsbtBatchEntryV1 {
                id: entry.id.clone(),
                request: prepared,
            });
        }
        let prepared = PreparedExternalPsbtBatchV1 {
            schema_version: 1,
            plan,
            entries,
        };
        if serde_json::to_vec(&prepared)
            .map_err(|_| ResourceLimit)?
            .len()
            > MAX_DEVICE_BATCH_BYTES
        {
            return Err(ResourceLimit);
        }
        Ok(prepared)
    }

    /// Reprepare from the approved original request and current sealed facts.
    /// No caller-supplied prepared envelope or device metadata grants authority.
    /// A late failure returns no batch result, even after earlier device passes.
    pub fn verify_external_psbt_batch_signing_passes(
        &self,
        request: &PsbtBatchRequestV1,
        returned: &[ExternalPsbtBatchEntryReturnV1],
        capabilities: &ExternalSignerCapabilitiesV2,
    ) -> Result<Vec<SignedPsbtEntryV1>, String> {
        if returned.len() != request.entries.len()
            || returned.is_empty()
            || returned.len() > crate::psbt_batch::MAX_BATCH_ENTRIES
        {
            return Err("signing.external_batch_coverage_changed".into());
        }
        let mut bytes = 0usize;
        for entry in returned {
            if entry.signed_passes.is_empty() || entry.signed_passes.len() > 8 {
                return Err("signing.external_batch_pass_count".into());
            }
            for pass in &entry.signed_passes {
                bytes = bytes
                    .checked_add(pass.len())
                    .filter(|bytes| *bytes <= MAX_DEVICE_BATCH_BYTES)
                    .ok_or("signing.external_batch_resource_limit")?;
            }
        }
        let prepared = self
            .prepare_external_psbt_batch_signing_request(request, capabilities)
            .map_err(|error| error.to_string())?;
        let mut results = Vec::with_capacity(returned.len());
        for ((original, prepared), returned) in
            request.entries.iter().zip(&prepared.entries).zip(returned)
        {
            if original.id != returned.id {
                return Err("signing.external_batch_order_changed".into());
            }
            let indices = prepared
                .request
                .operation_plan
                .operations
                .iter()
                .map(|op| op.input_index)
                .collect::<Vec<_>>();
            let psbt = self.verify_external_signing_passes(
                &prepared.request.prepared_psbt_base64,
                &returned.signed_passes,
                Some(&indices),
                original.options.finalize,
            )?;
            results.push(SignedPsbtEntryV1 {
                id: original.id.clone(),
                psbt,
                encoding: "base64".into(),
            });
        }
        if serde_json::to_vec(&results)
            .map_err(|_| "signing.external_batch_resource_limit")?
            .len()
            > MAX_BATCH_RESULT_BYTES
        {
            return Err("signing.external_batch_resource_limit".into());
        }
        Ok(results)
    }
}

#[cfg(test)]
#[path = "external_batch_tests.rs"]
mod tests;
