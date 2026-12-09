//! Bounded, versioned per-entry PSBT controls. Captions carry no authority.
use crate::builder::SignOptions;
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::psbt::Psbt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_BATCH_ENTRIES: usize = 16;
pub const MAX_BATCH_REQUEST_BYTES: usize = 512 * 1024;
pub const MAX_BATCH_PSBT_BYTES: usize = 256 * 1024;
pub const MAX_SUPPLIED_PARENT_BYTES: usize = 128 * 1024;
pub const MAX_SUPPLIED_PARENTS: usize = 25;

/// Untrusted transaction bytes, not host-authored asset or signing authority.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParentTransactionV1 {
    pub txid: String,
    pub raw_tx_hex: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParentEvidenceV1 {
    pub version: u8,
    pub transactions: Vec<ParentTransactionV1>,
}
impl ParentEvidenceV1 {
    pub(crate) fn validate(&self) -> Result<usize, String> {
        if self.version != 1
            || self.transactions.is_empty()
            || self.transactions.len() > MAX_SUPPLIED_PARENTS
        {
            return Err("parent.invalid_evidence".into());
        }
        let mut ids = HashSet::new();
        let mut bytes = 0usize;
        let canonical = |text: &str| {
            text.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        };
        for parent in &self.transactions {
            if parent.txid.len() != 64
                || !canonical(&parent.txid)
                || !ids.insert(&parent.txid)
                || parent.raw_tx_hex.len() < 20
                || parent.raw_tx_hex.len() % 2 != 0
                || parent.raw_tx_hex.len() > 2 * MAX_SUPPLIED_PARENT_BYTES
                || !canonical(&parent.raw_tx_hex)
            {
                return Err("parent.invalid_evidence".into());
            }
            bytes = bytes
                .checked_add(parent.raw_tx_hex.len() / 2)
                .filter(|n| *n <= MAX_SUPPLIED_PARENT_BYTES)
                .ok_or("parent.evidence_resource_limit")?;
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PsbtSigningOperationV1 {
    pub input_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Optional constraints on the exact descriptor key and full BIP32 path.
    /// These never confer signing authority or select a foreign key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PsbtSigningEntryV1 {
    pub id: String,
    pub psbt: String,
    pub encoding: String,
    #[serde(default)]
    pub options: SignOptions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operations: Option<Vec<PsbtSigningOperationV1>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purchase: Option<crate::purchase::PurchaseDeclarationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sale: Option<crate::sale::SaleDeclarationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_evidence: Option<ParentEvidenceV1>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PsbtBatchRequestV1 {
    pub version: u8,
    pub entries: Vec<PsbtSigningEntryV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<PsbtBatchReviewBindingV1>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PsbtBatchReviewBindingV1 {
    pub state_sha256: String,
    pub request_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedPsbtEntryV1 {
    pub id: String,
    pub psbt: String,
    pub encoding: String,
}

impl PsbtBatchRequestV1 {
    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_BATCH_REQUEST_BYTES {
            return Err("Batch request exceeds size bound".into());
        }
        let request: Self =
            serde_json::from_str(json).map_err(|_| "Invalid batch request".to_string())?;
        let raw: serde_json::Value =
            serde_json::from_str(json).map_err(|_| "Invalid batch request")?;
        for entry in raw["entries"].as_array().ok_or("Invalid batch request")? {
            for key in [
                "options",
                "operations",
                "caption",
                "purchase",
                "sale",
                "parentEvidence",
            ] {
                if entry.get(key).is_some_and(serde_json::Value::is_null) {
                    return Err("Null batch control".into());
                }
            }
            for key in [
                "payout",
                "parentEntryId",
                "scriptOperations",
                "package",
                "offer",
            ] {
                if entry["sale"]
                    .get(key)
                    .is_some_and(serde_json::Value::is_null)
                {
                    return Err("Null sale control".into());
                }
            }
            if entry["sale"]["offer"]
                .get("counterToEntryId")
                .is_some_and(serde_json::Value::is_null)
            {
                return Err("Null offer control".into());
            }
            if entry["sale"]["scriptOperations"]
                .as_array()
                .is_some_and(|operations| {
                    operations.iter().any(|op| {
                        op.get("derivationPath")
                            .is_some_and(serde_json::Value::is_null)
                    })
                })
            {
                return Err("Null script control".into());
            }
            for key in ["signInputs", "sighash", "finalize"] {
                if entry["options"]
                    .get(key)
                    .is_some_and(serde_json::Value::is_null)
                {
                    return Err("Null signing control".into());
                }
            }
        }
        request.validate()?;
        Ok(request)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 || self.entries.is_empty() || self.entries.len() > MAX_BATCH_ENTRIES {
            return Err("Invalid batch version or entry count".into());
        }
        let mut ids = HashSet::new();
        let mut total = 0usize;
        let mut parent_bytes = 0usize;
        let mut parent_count = 0usize;
        for entry in &self.entries {
            if let Some(evidence) = &entry.parent_evidence {
                if entry.sale.is_some() {
                    return Err("parent.sale_evidence_unsupported".into());
                }
                parent_bytes = parent_bytes
                    .checked_add(evidence.validate()?)
                    .filter(|n| *n <= MAX_SUPPLIED_PARENT_BYTES)
                    .ok_or("parent.evidence_resource_limit")?;
                parent_count = parent_count
                    .checked_add(evidence.transactions.len())
                    .filter(|n| *n <= MAX_SUPPLIED_PARENTS)
                    .ok_or("parent.evidence_resource_limit")?;
            }
            if let Some(sale) = &entry.sale {
                sale.validate()?;
            }
            if let Some(purchase) = &entry.purchase {
                purchase.validate()?;
            }
            if entry.id.is_empty()
                || entry.id.len() > 64
                || !entry
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
                || !ids.insert(&entry.id)
                || entry
                    .caption
                    .as_ref()
                    .is_some_and(|caption| caption.len() > 256)
                || entry.encoding != "base64"
            {
                return Err("Invalid batch entry identity, caption or encoding".into());
            }
            if entry.psbt.len() > MAX_BATCH_PSBT_BYTES * 4 / 3 + 4 {
                return Err("PSBT exceeds size bound".into());
            }
            let bytes = STANDARD
                .decode(&entry.psbt)
                .map_err(|_| "Invalid PSBT base64")?;
            total = total
                .checked_add(entry.psbt.len())
                .ok_or("Batch size overflow")?;
            if bytes.len() > MAX_BATCH_PSBT_BYTES
                || total > 480 * 1024
                || STANDARD.encode(&bytes) != entry.psbt
            {
                return Err("Batch exceeds size bound or noncanonical encoding".into());
            }
            crate::ancestry::precheck_psbt(&bytes)
                .map_err(|_| "Invalid or oversized PSBT parent")?;
            let psbt = Psbt::deserialize(&bytes).map_err(|_| "Invalid PSBT")?;
            if psbt.version != 0
                || ![1, 2, 3].contains(&psbt.unsigned_tx.version.0)
                || psbt.inputs.is_empty()
                || psbt.inputs.len() > 256
                || psbt.outputs.is_empty()
                || psbt.outputs.len() > 256
            {
                return Err("Unsupported batch PSBT version or shape".into());
            }
            // V3 changes relay/package policy, not PSBT encoding or signing
            // authority. Qualify generic exact-transaction software review
            // separately from declared sale/purchase and device operations.
            // This does not establish package relay or collection-offer intent.
            if psbt.unsigned_tx.version.0 == 3 && (entry.purchase.is_some() || entry.sale.is_some())
            {
                return Err("signing.transaction_version_unqualified".into());
            }
            if let Some(operations) = &entry.operations {
                if operations.is_empty() || operations.len() > 256 {
                    return Err("Invalid operation count".into());
                }
                let mut seen = HashSet::new();
                for operation in operations {
                    if operation
                        .address
                        .as_ref()
                        .is_some_and(|address| address.is_empty() || address.len() > 160)
                        || operation.input_index >= psbt.inputs.len()
                        || !seen.insert(operation.input_index)
                        || operation.public_key.as_ref().is_some_and(|key| {
                            ![64, 66].contains(&key.len())
                                || !key
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        })
                        || operation
                            .derivation_path
                            .as_ref()
                            .is_some_and(|path| path.len() > 128 || !path.starts_with("m/"))
                    {
                        return Err("Invalid or duplicate selected operation".into());
                    }
                }
            }
        }
        if serde_json::to_vec(self).map_err(|_| "Invalid batch")?.len() > MAX_BATCH_REQUEST_BYTES {
            return Err("Batch request exceeds size bound".into());
        }
        Ok(())
    }
}

impl PsbtSigningEntryV1 {
    pub fn effective_options(&self) -> Result<SignOptions, String> {
        let mut options = self.options.clone();
        if let Some(operations) = &self.operations {
            let indices: Vec<_> = operations
                .iter()
                .map(|operation| operation.input_index)
                .collect();
            if options
                .sign_inputs
                .as_ref()
                .is_some_and(|existing| *existing != indices)
            {
                return Err("Conflicting operation and input selections".into());
            }
            options.sign_inputs = Some(indices);
        }
        Ok(options)
    }
    pub fn verify_prepared_operations(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        network: bitcoin::Network,
    ) -> Result<(), String> {
        self.verify_prepared_operations_with_script_paths(
            psbt,
            indices,
            network,
            &std::collections::BTreeMap::new(),
        )
    }

    /// `script_paths` holds the selected inputs the wallet resolved to one
    /// approved inscription-reveal leaf, with that leaf's key and full path.
    /// Every other script path stays refused.
    pub(crate) fn verify_prepared_operations_with_script_paths(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        network: bitcoin::Network,
        script_paths: &std::collections::BTreeMap<usize, (String, String)>,
    ) -> Result<(), String> {
        for &index in indices {
            let input = &psbt.inputs[index];
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "Missing selected prevout")?;
            if script_paths.contains_key(&index) {
                continue;
            }
            // Batch signing covers descriptor key spends and, through
            // `script_paths`, approved inscription-reveal leaves. Arbitrary
            // script paths and multiple selected keys/leaves stay refused.
            if !input.tap_scripts.is_empty()
                || !input.tap_script_sigs.is_empty()
                || input.tap_merkle_root.is_some()
                || input.witness_script.is_some()
                || prevout.script_pubkey.is_p2sh()
                    && !input.redeem_script.as_ref().is_some_and(|script| {
                        script.is_p2wpkh() && script.to_p2sh() == prevout.script_pubkey
                    })
                || !(prevout.script_pubkey.is_p2tr()
                    || prevout.script_pubkey.is_p2wpkh()
                    || prevout.script_pubkey.is_p2pkh()
                    || prevout.script_pubkey.is_p2sh())
            {
                return Err("Unsupported batch signing script path".into());
            }
        }
        for operation in self.operations.iter().flatten() {
            let prevout = psbt
                .spend_utxo(operation.input_index)
                .map_err(|_| "Missing selected prevout")?;
            if let Some(address) = &operation.address {
                let expected = address
                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                    .map_err(|_| "Invalid selected address")?
                    .require_network(network)
                    .map_err(|_| "Selected address network mismatch")?;
                if expected.script_pubkey() != prevout.script_pubkey {
                    return Err("Selected address does not match the wallet input".into());
                }
            }
            let keys = match script_paths.get(&operation.input_index) {
                Some(key) => vec![key.clone()],
                None => input_key_sources(psbt, operation.input_index)?,
            };
            if !keys.iter().any(|(key, path)| {
                operation
                    .public_key
                    .as_ref()
                    .is_none_or(|requested| requested == key)
                    && operation
                        .derivation_path
                        .as_ref()
                        .is_none_or(|requested| requested == path)
            }) {
                return Err(
                    "Selected key or derivation path does not match the wallet input".into(),
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn input_key_sources(
    psbt: &Psbt,
    index: usize,
) -> Result<Vec<(String, String)>, String> {
    let input = &psbt.inputs[index];
    let prevout = psbt
        .spend_utxo(index)
        .map_err(|_| "Missing selected prevout")?;
    let mut keys: Vec<_> = input
        .bip32_derivation
        .iter()
        .filter(|(key, _)| {
            let key = bitcoin::PublicKey::new(**key);
            let legacy = bitcoin::ScriptBuf::new_p2pkh(&key.pubkey_hash());
            let segwit = key
                .wpubkey_hash()
                .ok()
                .map(|hash| bitcoin::ScriptBuf::new_p2wpkh(&hash));
            legacy == prevout.script_pubkey
                || segwit.as_ref().is_some_and(|script| {
                    *script == prevout.script_pubkey
                        || input.redeem_script.as_ref() == Some(script)
                            && script.to_p2sh() == prevout.script_pubkey
                })
        })
        .map(|(key, (_, path))| (key.to_string(), format!("m/{path}")))
        .collect();
    keys.extend(
        input
            .tap_key_origins
            .iter()
            .filter(|(key, (leaves, _))| {
                leaves.is_empty()
                    && input.tap_internal_key.as_ref() == Some(*key)
                    && bitcoin::ScriptBuf::new_p2tr(
                        &bitcoin::secp256k1::Secp256k1::verification_only(),
                        **key,
                        None,
                    ) == prevout.script_pubkey
            })
            .map(|(key, (_, (_, path)))| (key.to_string(), format!("m/{path}"))),
    );
    Ok(keys)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolvedPsbtOperationV1 {
    pub input_index: usize,
    pub public_key: String,
    pub derivation_path: String,
    pub address: String,
    pub outpoint: String,
    pub value_sats: u64,
    pub kind: String,
    pub sighash: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_form: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PsbtEntrySigningPlanV1 {
    pub review_facts: crate::review_facts::ReviewFactsV1,
    pub id: String,
    pub unsigned_txid: String,
    pub input_count: usize,
    pub operations: Vec<ResolvedPsbtOperationV1>,
    pub finalize: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PsbtBatchSigningPlanV1 {
    pub version: u8,
    pub request_sha256: String,
    pub state_sha256: String,
    pub entries: Vec<PsbtEntrySigningPlanV1>,
}
impl PsbtBatchSigningPlanV1 {
    pub fn review_binding(&self) -> PsbtBatchReviewBindingV1 {
        PsbtBatchReviewBindingV1 {
            state_sha256: self.state_sha256.clone(),
            request_sha256: self.request_sha256.clone(),
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.state_sha256.len() != 64
            || !self
                .state_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || self.version != 1
            || self.request_sha256.len() != 64
            || !self
                .request_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || self.entries.is_empty()
            || self.entries.len() > MAX_BATCH_ENTRIES
        {
            return Err("Invalid signing plan".into());
        }
        let mut ids = HashSet::new();
        for entry in &self.entries {
            entry.review_facts.validate(entry.input_count)?;
            if !ids.insert(&entry.id)
                || entry.id.is_empty()
                || entry.id.len() > 64
                || !entry
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                || entry.unsigned_txid.parse::<bitcoin::Txid>().is_err()
                || entry.input_count == 0
                || entry.input_count > 256
                || entry.operations.is_empty()
                || entry.operations.len() > 256
            {
                return Err("Invalid signing plan entry".into());
            }
            let mut inputs = HashSet::new();
            let mut groups =
                std::collections::BTreeMap::<usize, Vec<&ResolvedPsbtOperationV1>>::new();
            for operation in &entry.operations {
                if operation.input_index >= entry.input_count
                    || !inputs.insert((
                        operation.input_index,
                        &operation.public_key,
                        &operation.leaf_hash,
                    ))
                    || operation.value_sats > 2_100_000_000_000_000
                    || operation.outpoint.parse::<bitcoin::OutPoint>().is_err()
                    || operation.address.len() > 160
                    || operation
                        .address
                        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                        .is_err()
                    || operation.derivation_path.len() > 128
                    || operation
                        .derivation_path
                        .parse::<bitcoin::bip32::DerivationPath>()
                        .is_err()
                {
                    return Err("Invalid signing operation".into());
                }
                if !matches!(
                    operation.kind.as_str(),
                    "p2tr-script-path"
                        | "p2tr-inscription-reveal"
                        | "p2tr-sale-authorization"
                        | "p2tr-recovery-authorization"
                        | "p2tr-partial-authorization"
                ) && (operation.leaf_hash.is_some() || operation.key_form.is_some())
                {
                    return Err("Unsupported signing operation".into());
                }
                let group = groups.entry(operation.input_index).or_default();
                if !group.is_empty()
                    && (operation.kind != "p2tr-script-path"
                        || group.iter().any(|previous| {
                            previous.kind != operation.kind
                                || previous.leaf_hash == operation.leaf_hash
                                    && (previous.derivation_path == operation.derivation_path
                                        || previous.public_key == operation.public_key)
                                || previous.address != operation.address
                                || previous.outpoint != operation.outpoint
                                || previous.value_sats != operation.value_sats
                        }))
                {
                    return Err("Conflicting signing operations".into());
                }
                group.push(operation);
                match operation.kind.as_str() {
                    "p2tr-script-path" | "p2tr-sale-authorization"
                        if (operation.kind != "p2tr-sale-authorization"
                            || operation.sighash == 0x83)
                            && [0, 1, 3, 0x81, 0x83].contains(&operation.sighash)
                            && operation
                                .public_key
                                .parse::<bitcoin::secp256k1::XOnlyPublicKey>()
                                .is_ok()
                            && operation.leaf_hash.as_ref().is_some_and(|leaf| {
                                leaf.parse::<bitcoin::TapLeafHash>().is_ok()
                            })
                            && operation
                                .key_form
                                .as_ref()
                                .is_some_and(|form| ["raw", "bip86"].contains(&form.as_str())) => {}
                    // Core emits this only for an approved inscription-reveal
                    // leaf that pushes the wallet's own untweaked key: one
                    // signature per input, committing to every output.
                    "p2tr-inscription-reveal"
                        if [0, 1].contains(&operation.sighash)
                            && operation
                                .public_key
                                .parse::<bitcoin::secp256k1::XOnlyPublicKey>()
                                .is_ok()
                            && operation.leaf_hash.as_ref().is_some_and(|leaf| {
                                leaf.parse::<bitcoin::TapLeafHash>().is_ok()
                            })
                            && operation.key_form.as_deref() == Some("raw") => {}
                    "p2tr-partial-authorization"
                        if [3, 129, 131].contains(&operation.sighash)
                            && operation
                                .key_form
                                .as_ref()
                                .is_some_and(|s| ["raw", "bip86"].contains(&s.as_str()))
                            && operation
                                .public_key
                                .parse::<bitcoin::secp256k1::XOnlyPublicKey>()
                                .is_ok() => {}
                    "p2tr-recovery-authorization"
                        if operation.sighash == 0x81
                            && operation.leaf_hash.is_none()
                            && operation
                                .key_form
                                .as_ref()
                                .is_some_and(|s| ["raw", "bip86"].contains(&s.as_str()))
                            && operation
                                .public_key
                                .parse::<bitcoin::secp256k1::XOnlyPublicKey>()
                                .is_ok() => {}
                    "p2tr-key-path"
                        if [0, 1].contains(&operation.sighash)
                            && operation
                                .public_key
                                .parse::<bitcoin::secp256k1::XOnlyPublicKey>()
                                .is_ok() => {}
                    "ecdsa-key"
                        if operation.sighash == 1
                            && operation.public_key.parse::<bitcoin::PublicKey>().is_ok() => {}
                    _ => return Err("Unsupported signing operation".into()),
                }
            }
            for group in groups.values() {
                for op in group {
                    if op.kind == "p2tr-partial-authorization" {
                        if group.len() != 1
                            || entry.operations.len() != 1
                            || entry.input_count != 1
                            || entry.finalize
                            || entry.review_facts.level
                                != crate::ordinals::shield::WarningLevel::Warn
                            || entry.review_facts.informational_only
                            || (entry.review_facts.reasons
                                != [crate::review_facts::ReviewReasonV1::new(
                                    crate::review_facts::ReviewReasonCodeV1::PartialAuthorization,
                                    None,
                                )] && entry.review_facts.reasons != [
                                    crate::review_facts::ReviewReasonV1::new(crate::review_facts::ReviewReasonCodeV1::PartialAuthorization, None),
                                    crate::review_facts::ReviewReasonV1::new(crate::review_facts::ReviewReasonCodeV1::AssetsUnverified, None),
                                ])
                        {
                            return Err("Invalid signature authorization".into());
                        }
                        continue;
                    }
                    if op.kind == "p2tr-recovery-authorization" {
                        if group.len() != 1
                            || entry.operations.len() != 1
                            || entry.input_count != 1
                            || entry.finalize
                            || entry.review_facts.level
                                != crate::ordinals::shield::WarningLevel::Warn
                            || entry.review_facts.informational_only
                            || entry.review_facts.reasons
                                != [crate::review_facts::ReviewReasonV1::new(
                                    crate::review_facts::ReviewReasonCodeV1::ConditionalRecovery,
                                    None,
                                )]
                        {
                            return Err("Invalid recovery authorization".into());
                        }
                        continue;
                    }
                    if op.kind == "p2tr-sale-authorization" {
                        if group.len() != 1
                            || entry.operations.len() != 1
                            || entry.input_count != 1
                            || entry.finalize
                            || entry.review_facts.level
                                != crate::ordinals::shield::WarningLevel::Warn
                            || !entry.review_facts.reasons.iter().any(|r| {
                                r.code == crate::review_facts::ReviewReasonCodeV1::ConditionalSale
                            })
                        {
                            return Err("Invalid conditional sale operation".into());
                        }
                        continue;
                    }
                    if ![0, 1].contains(&op.sighash)
                        && !group.iter().any(|other| {
                            other.leaf_hash == op.leaf_hash
                                && [0, 1].contains(&other.sighash)
                                && other.public_key != op.public_key
                        })
                    {
                        return Err("Insufficient signing commitment".into());
                    }
                }
            }
        }
        Ok(())
    }
}
