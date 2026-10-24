//! The deliberately small executed-script model for fixed-consideration sales.
//! Recognizing a pubkey push is insufficient: every admitted satisfaction is
//! described here. This module grants no ownership or asset authority.
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::{Psbt, ScriptBuf, TapSighashType};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SaleLeaf {
    pub keys: Vec<XOnlyPublicKey>,
    pub script: ScriptBuf,
    pub control: ControlBlock,
    pub hash: TapLeafHash,
}

impl SaleLeaf {
    /// Exact single CHECKSIG or mandatory two-key AND. No branches, thresholds,
    /// CODESEPARATOR, annex, `OP_SUCCESS` or alternative satisfaction is admitted.
    pub fn parse(script: &bitcoin::Script) -> Result<Vec<XOnlyPublicKey>, String> {
        let bytes = script.as_bytes();
        let key = |at: usize| {
            if bytes.get(at) != Some(&32) {
                return Err("signing.unsupported_script".into());
            }
            XOnlyPublicKey::from_slice(
                bytes
                    .get(at + 1..at + 33)
                    .ok_or("signing.unsupported_script")?,
            )
            .map_err(|_| "signing.unsupported_script".to_string())
        };
        let keys = match bytes.len() {
            34 if bytes[33] == 0xac => vec![key(0)?],
            68 if bytes[33] == 0xad && bytes[67] == 0xac => vec![key(0)?, key(34)?],
            70 if bytes[33] == 0xac && bytes[67..] == [0xba, 0x52, 0x9c] => {
                vec![key(0)?, key(34)?]
            }
            _ => return Err("signing.unsupported_script".into()),
        };
        if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
            return Err("signing.duplicate_key".into());
        }
        Ok(keys)
    }

    pub fn resolve(psbt: &Psbt, index: usize, selected: TapLeafHash) -> Result<Self, String> {
        let input = psbt.inputs.get(index).ok_or("signing.invalid_input")?;
        let prevout = psbt
            .spend_utxo(index)
            .map_err(|_| "signing.missing_prevout")?;
        if !prevout.script_pubkey.is_p2tr()
            || input.final_script_witness.is_some()
            || input.final_script_sig.is_some()
            || input.tap_key_sig.is_some()
            || input.witness_script.is_some()
            || input.redeem_script.is_some()
        {
            return Err("signing.unsupported_script".into());
        }
        let output = XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..])
            .map_err(|_| "signing.invalid_output_key")?;
        let secp = Secp256k1::verification_only();
        let candidates: Vec<_> = input
            .tap_scripts
            .iter()
            .filter(|(_, (script, version))| TapLeafHash::from_script(script, *version) == selected)
            .collect();
        // Multiple proofs for the same leaf are ambiguous too: a caller must
        // supply the exact spending path that was approved.
        if candidates.len() != 1 {
            return Err("signing.ambiguous_leaf".into());
        }
        let (control, (script, version)) = candidates[0];
        if *version != LeafVersion::TapScript
            || control.leaf_version != *version
            || !control.verify_taproot_commitment(&secp, output, script)
            || input
                .tap_internal_key
                .is_some_and(|key| key != control.internal_key)
            || input.tap_merkle_root.is_some_and(|root| {
                let mut node = bitcoin::TapNodeHash::from_script(script, *version);
                for sibling in &control.merkle_branch {
                    node = bitcoin::TapNodeHash::from_node_hashes(node, *sibling);
                }
                node != root
            })
        {
            return Err("signing.invalid_taproot_commitment".into());
        }
        Ok(Self {
            keys: Self::parse(script)?,
            script: script.clone(),
            control: control.clone(),
            hash: selected,
        })
    }

    /// The ACP operation is releasable only alongside an indispensable distinct
    /// wallet key in this exact executed condition. Foreign signatures, another
    /// removable input and coordinator assertions cannot establish that fact.
    pub fn validate_modes(
        &self,
        operations: &[(XOnlyPublicKey, TapSighashType)],
        input_sighash: Option<bitcoin::psbt::PsbtSighashType>,
    ) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for (key, mode) in operations {
            if !self.keys.contains(key) || !seen.insert(*key) {
                return Err("signing.duplicate_or_unselected_key".into());
            }
            if !matches!(
                mode,
                TapSighashType::Default
                    | TapSighashType::All
                    | TapSighashType::SinglePlusAnyoneCanPay
            ) {
                return Err("signing.unsupported_sighash".into());
            }
        }
        if operations.is_empty() {
            return Err("signing.empty_selection".into());
        }
        let mixed = operations
            .iter()
            .any(|(_, mode)| *mode == TapSighashType::SinglePlusAnyoneCanPay);
        if mixed {
            if self.keys.len() != 2
                || operations.len() != 2
                || !operations
                    .iter()
                    .any(|(_, mode)| matches!(mode, TapSighashType::Default | TapSighashType::All))
            {
                return Err("signing.commitment_insufficient".into());
            }
            // Even an input-wide value matching one signature contradicts the
            // other. Never mutate it to create an apparently consistent PSBT.
            if input_sighash.is_some() {
                return Err("signing.conflicting_sighash".into());
            }
        } else if input_sighash.is_some_and(|value| {
            operations
                .iter()
                .any(|(_, mode)| value.to_u32() != *mode as u32)
        }) {
            return Err("signing.conflicting_sighash".into());
        }
        Ok(())
    }

    /// Verify against the original transaction and original script proof. Never
    /// accept a signer-supplied change of key, leaf, amount, output or sighash.
    pub fn verify_signature(
        &self,
        psbt: &Psbt,
        index: usize,
        key: XOnlyPublicKey,
        signature: &bitcoin::taproot::Signature,
    ) -> Result<(), String> {
        use bitcoin::sighash::{Prevouts, SighashCache};
        if !self.keys.contains(&key) {
            return Err("signing.unselected_key".into());
        }
        // ALL prevouts are authenticated separately, including when this hash
        // uses ACP. They remain mandatory evidence for fee and sat-flow facts.
        let prevouts = (0..psbt.inputs.len())
            .map(|i| psbt.spend_utxo(i))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "signing.missing_prevout")?;
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                index,
                &Prevouts::All(&prevouts),
                self.hash,
                signature.sighash_type,
            )
            .map_err(|_| "signing.invalid_sighash")?;
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature.signature,
                &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                &key,
            )
            .map_err(|_| "signing.invalid_signature".into())
    }

    pub fn finalize(&self, psbt: &mut Psbt, index: usize) -> Result<(), String> {
        let mut stack = Vec::new();
        for key in self.keys.iter().rev() {
            let signature = psbt.inputs[index]
                .tap_script_sigs
                .get(&(*key, self.hash))
                .ok_or("signing.incomplete_script_satisfaction")?;
            self.verify_signature(psbt, index, *key, signature)?;
            stack.push(signature.to_vec());
        }
        stack.push(self.script.as_bytes().to_vec());
        stack.push(self.control.serialize());
        // Retain original metadata and foreign records, including signatures.
        psbt.inputs[index].final_script_witness = Some(bitcoin::Witness::from_slice(&stack));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
