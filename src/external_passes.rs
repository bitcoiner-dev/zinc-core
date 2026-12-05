//! SDK-only PSBT copies for exact standard-policy device operations.
//! Canonical metadata is retained separately and restored only after verification.
use crate::external_signing::{
    ecdsa_key_matches, ExternalSigningDerivationV1, ExternalSigningInputTypeV1,
    ExternalSigningOperationPlanV1, ExternalSigningPlanV2, RequirementsDerivationError,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{
    hashes::{sha256, Hash},
    Psbt, ScriptBuf,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalSigningDevicePassV1 {
    pub schema_version: u16,
    pub canonical_psbt_sha256: String,
    pub psbt_base64: String,
    pub psbt_sha256: String,
    pub psbt_v2_base64: String,
    pub psbt_v2_sha256: String,
    pub input_indices: Vec<usize>,
    pub input_type: ExternalSigningInputTypeV1,
    pub master_fingerprint_hex: String,
    pub account_path: String,
}

fn account_path(origin: &ExternalSigningDerivationV1) -> String {
    origin.path.split('/').take(4).collect::<Vec<_>>().join("/")
}

fn source_matches(
    source: &bitcoin::bip32::KeySource,
    origin: &ExternalSigningDerivationV1,
) -> bool {
    let path = source.1.to_string();
    let path = if path == "m" || path.starts_with("m/") {
        path
    } else {
        format!("m/{path}")
    };
    source.0.to_string() == origin.master_fingerprint_hex && path == origin.path
}

pub(crate) fn derive_device_signing_passes(
    canonical: &Psbt,
    operations: &ExternalSigningOperationPlanV1,
    signing: &ExternalSigningPlanV2,
) -> Result<Vec<ExternalSigningDevicePassV1>, RequirementsDerivationError> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for op in &operations.operations {
        groups
            .entry((
                op.input_type,
                op.derivation.master_fingerprint_hex.clone(),
                account_path(&op.derivation),
            ))
            .or_default()
            .push(op);
    }
    if groups.len() > 8 {
        return Err(RequirementsDerivationError::DevicePassScopeUnsupported);
    }
    let passes: Vec<ExternalSigningDevicePassV1> = groups
        .into_iter()
        .map(|((input_type, fingerprint, path), selected)| {
            let mut device = canonical.clone();
            // The SDK may repair unrelated origins by asking a device for paths.
            // Give it only the exact selected keys; no global xpub is authority.
            device.xpub.clear();
            for (index, input) in device.inputs.iter_mut().enumerate() {
                let operation = selected.iter().find(|op| op.input_index == index);
                input.bip32_derivation.retain(|key, source| {
                    operation.is_some_and(|op| {
                        input_type != ExternalSigningInputTypeV1::P2trKeyPath
                            && key.to_string() == op.public_key_hex
                            && source_matches(source, &op.derivation)
                    })
                });
                input.tap_key_origins.retain(|key, (leaves, source)| {
                    operation.is_some_and(|op| {
                        input_type == ExternalSigningInputTypeV1::P2trKeyPath
                            && leaves.is_empty()
                            && key.to_string() == op.public_key_hex
                            && source_matches(source, &op.derivation)
                    })
                });
            }
            for (index, output) in device.outputs.iter_mut().enumerate() {
                // Only Core-verified owned change for this exact account policy.
                // Foreign metadata stays in canonical, not in SDK change hints.
                let origin = signing.outputs[index].derivation.as_ref().filter(|origin| {
                    origin.master_fingerprint_hex == fingerprint && account_path(origin) == path
                });
                let script = &canonical.unsigned_tx.output[index].script_pubkey;
                output.bip32_derivation.retain(|key, source| {
                    origin.is_some_and(|origin| {
                        input_type != ExternalSigningInputTypeV1::P2trKeyPath
                            && source_matches(source, origin)
                            && ecdsa_key_matches(
                                script,
                                canonical.outputs[index].redeem_script.as_ref(),
                                *key,
                            )
                    })
                });
                output.tap_key_origins.retain(|key, (leaves, source)| {
                    origin.is_some_and(|origin| {
                        input_type == ExternalSigningInputTypeV1::P2trKeyPath
                            && leaves.is_empty()
                            && source_matches(source, origin)
                            && output.tap_internal_key == Some(*key)
                            && output.tap_tree.is_none()
                            && ScriptBuf::new_p2tr(
                                &bitcoin::secp256k1::Secp256k1::verification_only(),
                                *key,
                                None,
                            ) == *script
                    })
                });
            }
            let bytes = device.serialize();
            let v2 = crate::device_psbt_v2::encode(&device)
                .map_err(|_| RequirementsDerivationError::DeviceEncodingUnsupported)?;
            Ok(ExternalSigningDevicePassV1 {
                schema_version: 1,
                canonical_psbt_sha256: operations.psbt_sha256.clone(),
                psbt_sha256: sha256::Hash::hash(&bytes).to_string(),
                psbt_base64: STANDARD.encode(bytes),
                psbt_v2_sha256: sha256::Hash::hash(&v2).to_string(),
                psbt_v2_base64: STANDARD.encode(v2),
                input_indices: selected.iter().map(|op| op.input_index).collect(),
                input_type,
                master_fingerprint_hex: fingerprint,
                account_path: path,
            })
        })
        .collect::<Result<_, _>>()?;
    if passes
        .iter()
        .map(|pass| pass.psbt_base64.len() + pass.psbt_v2_base64.len())
        .sum::<usize>()
        > 16 * 1024 * 1024
    {
        return Err(RequirementsDerivationError::DevicePassPayloadLimit);
    }
    Ok(passes)
}

/// A device may add signature fields, not redefine the SDK baseline. Selected
/// origins may be removed by serialization; canonical originals are retained.
pub(crate) fn validate_device_return_metadata(
    expected: &Psbt,
    returned: &Psbt,
    selected: &[usize],
) -> Result<(), String> {
    if expected.unsigned_tx != returned.unsigned_tx
        || expected.xpub != returned.xpub
        || expected.proprietary != returned.proprietary
        || expected.unknown != returned.unknown
        || expected.version != returned.version
        || expected.outputs != returned.outputs
        || expected.inputs.len() != returned.inputs.len()
    {
        return Err("Security Violation: Device changed the scoped PSBT metadata".into());
    }
    for (index, (before, after)) in expected.inputs.iter().zip(&returned.inputs).enumerate() {
        if !selected.contains(&index) {
            if before != after {
                return Err("Security Violation: Device changed an unselected input".into());
            }
            continue;
        }
        let mut without_signatures = after.clone();
        without_signatures
            .partial_sigs
            .clone_from(&before.partial_sigs);
        without_signatures.tap_key_sig = before.tap_key_sig;
        without_signatures
            .tap_script_sigs
            .clone_from(&before.tap_script_sigs);
        without_signatures
            .final_script_sig
            .clone_from(&before.final_script_sig);
        without_signatures
            .final_script_witness
            .clone_from(&before.final_script_witness);
        if after.bip32_derivation.is_empty() {
            without_signatures
                .bip32_derivation
                .clone_from(&before.bip32_derivation);
        }
        if after.tap_key_origins.is_empty() {
            without_signatures
                .tap_key_origins
                .clone_from(&before.tap_key_origins);
        }
        if without_signatures != *before {
            return Err(
                "Security Violation: Device changed a selected input's approved metadata".into(),
            );
        }
    }
    Ok(())
}
