//! The deliberately small executed-script model for fixed-consideration sales.
//! Recognizing a pubkey push is insufficient: every admitted satisfaction is
//! described here. This module grants no ownership or asset authority.
use bdk_wallet::miniscript::psbt::PsbtInputSatisfier;
use bdk_wallet::miniscript::{Miniscript, Tap, Terminal};
use bitcoin::hashes::{sha256, Hash};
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
    /// Parse with the existing vetted Miniscript implementation, then restrict
    /// the AST to the reviewed subset. No byte scanning mistakes push data for
    /// executable opcodes; unsupported envelopes/branches remain refused.
    fn model(script: &bitcoin::Script) -> Result<Miniscript<XOnlyPublicKey, Tap>, String> {
        if script.len() > 2048 {
            return Err("signing.script_resource_bound".into());
        }
        let model = Miniscript::<XOnlyPublicKey, Tap>::parse(script).map_err(|_| {
            use bdk_wallet::miniscript::ForEachKey;
            let mut keys = BTreeSet::new();
            let duplicate = Miniscript::<XOnlyPublicKey, Tap>::parse_insane(script)
                .is_ok_and(|m| !m.for_each_key(|key| keys.insert(*key)));
            if duplicate {
                "signing.duplicate_key"
            } else {
                "signing.unsupported_script"
            }
        })?;
        if model.encode().as_script() != script {
            return Err("signing.noncanonical_script".into());
        }
        fn visit(
            ms: &Miniscript<XOnlyPublicKey, Tap>,
            depth: usize,
            keys: &mut Vec<XOnlyPublicKey>,
        ) -> Result<(), String> {
            if depth > 12 {
                return Err("signing.script_resource_bound".into());
            }
            match &ms.node {
                Terminal::PkK(key) => keys.push(*key),
                Terminal::MultiA(threshold) if threshold.n() <= 8 => {
                    keys.extend(threshold.iter().copied());
                }
                Terminal::Check(sub) | Terminal::Verify(sub) => visit(sub, depth + 1, keys)?,
                Terminal::AndV(a, b) => {
                    visit(a, depth + 1, keys)?;
                    visit(b, depth + 1, keys)?;
                }
                Terminal::After(_) | Terminal::Older(_) | Terminal::Sha256(_) => {}
                _ => return Err("signing.unsupported_script".into()),
            }
            Ok(())
        }
        let mut keys = Vec::new();
        visit(&model, 0, &mut keys)?;
        if keys.is_empty() || keys.len() > 8 {
            return Err("signing.script_resource_bound".into());
        }
        if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
            return Err("signing.duplicate_key".into());
        }
        Ok(model)
    }
    pub fn parse(script: &bitcoin::Script) -> Result<Vec<XOnlyPublicKey>, String> {
        use bdk_wallet::miniscript::ForEachKey;
        let model = Self::model(script)?;
        let mut keys = Vec::new();
        model.for_each_key(|key| {
            keys.push(*key);
            true
        });
        Ok(keys)
    }
    pub(crate) fn mandatory_keys(&self) -> Result<BTreeSet<XOnlyPublicKey>, String> {
        fn required(ms: &Miniscript<XOnlyPublicKey, Tap>) -> BTreeSet<XOnlyPublicKey> {
            match &ms.node {
                Terminal::PkK(key) => BTreeSet::from([*key]),
                Terminal::MultiA(t) if t.k() == t.n() => t.iter().copied().collect(),
                Terminal::Check(sub) | Terminal::Verify(sub) => required(sub),
                Terminal::AndV(a, b) => required(a).union(&required(b)).copied().collect(),
                _ => BTreeSet::new(),
            }
        }
        Ok(required(&Self::model(&self.script)?))
    }
    /// Conditions are committed transaction fields, not a claim of current
    /// mempool admission or of a deadline after which another path disappears.
    pub fn conditions(&self) -> Result<Vec<String>, String> {
        fn walk(ms: &Miniscript<XOnlyPublicKey, Tap>, out: &mut Vec<String>) {
            match &ms.node {
                Terminal::MultiA(t) => out.push(format!("threshold:{}-of-{}", t.k(), t.n())),
                Terminal::After(n) => out.push(format!("absolute-lock:{}", n.to_consensus_u32())),
                Terminal::Older(n) => out.push(format!("relative-lock:{}", n.to_consensus_u32())),
                Terminal::Sha256(h) => out.push(format!("sha256:{h}")),
                Terminal::Check(s) | Terminal::Verify(s) => walk(s, out),
                Terminal::AndV(a, b) => {
                    walk(a, out);
                    walk(b, out);
                }
                _ => {}
            }
        }
        let mut result = Vec::new();
        walk(&Self::model(&self.script)?, &mut result);
        if result.len() > 16 {
            return Err("signing.script_resource_bound".into());
        }
        Ok(result)
    }
    fn satisfaction(&self, psbt: &Psbt, index: usize) -> Result<Vec<Vec<u8>>, String> {
        let input = psbt.inputs.get(index).ok_or("signing.invalid_input")?;
        // PsbtInputSatisfier obtains preimages from the PSBT; validate every
        // supplied SHA256 entry before it can become an executable witness.
        if input
            .sha256_preimages
            .iter()
            .any(|(hash, value)| value.len() != 32 || sha256::Hash::hash(value) != *hash)
        {
            return Err("signing.invalid_preimage".into());
        }
        Self::model(&self.script)?
            .satisfy(PsbtInputSatisfier::new(psbt, index))
            .map_err(|_| "signing.incomplete_script_satisfaction".into())
    }
    /// Check satisfaction using placeholders for only the selected forthcoming
    /// signatures, before any key access. Every foreign signature is verified.
    pub fn preflight_finalization(
        &self,
        psbt: &Psbt,
        index: usize,
        operations: &[(XOnlyPublicKey, TapSighashType)],
    ) -> Result<(), String> {
        let mut proof = psbt.clone();
        for ((key, leaf), sig) in &psbt.inputs[index].tap_script_sigs {
            if *leaf == self.hash && self.keys.contains(key) {
                self.verify_signature(psbt, index, *key, sig)?;
            }
        }
        let placeholder = bitcoin::secp256k1::schnorr::Signature::from_slice(&[1; 64])
            .map_err(|_| "signing.invalid_signature")?;
        for (key, mode) in operations {
            proof.inputs[index].tap_script_sigs.insert(
                (*key, self.hash),
                bitcoin::taproot::Signature {
                    signature: placeholder,
                    sighash_type: *mode,
                },
            );
        }
        self.satisfaction(&proof, index).map(|_| ())
    }

    pub fn resolve(psbt: &Psbt, index: usize, selected: TapLeafHash) -> Result<Self, String> {
        let input = psbt.inputs.get(index).ok_or("signing.invalid_input")?;
        let prevout = psbt
            .spend_utxo(index)
            .map_err(|_| "signing.missing_prevout")?;
        if input.tap_scripts.len() > 8 {
            return Err("signing.script_resource_bound".into());
        }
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
        if control.merkle_branch.len() > 8 {
            return Err("signing.script_resource_bound".into());
        }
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

    /// Prove that every committed branch is disclosed. Known leaves may build
    /// internal nodes only when BOTH children are already reconstructed; opaque
    /// sibling hashes never establish ownership of a funding output.
    pub fn complete_tree(psbt: &Psbt, index: usize) -> Result<Vec<Self>, String> {
        let input = psbt.inputs.get(index).ok_or("signing.invalid_input")?;
        if input.tap_scripts.is_empty() || input.tap_scripts.len() > 8 {
            return Err("signing.script_resource_bound".into());
        }
        let leaves = input
            .tap_scripts
            .values()
            .map(|(script, version)| {
                Self::resolve(psbt, index, TapLeafHash::from_script(script, *version))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let internal = leaves[0].control.internal_key;
        let mut nodes: BTreeSet<_> = leaves
            .iter()
            .map(|leaf| bitcoin::TapNodeHash::from_script(&leaf.script, LeafVersion::TapScript))
            .collect();
        let mut roots = BTreeSet::new();
        loop {
            let before = nodes.len();
            for leaf in &leaves {
                if leaf.control.internal_key != internal {
                    return Err("sale.unverified_parent_control".into());
                }
                let mut node =
                    bitcoin::TapNodeHash::from_script(&leaf.script, LeafVersion::TapScript);
                for sibling in &leaf.control.merkle_branch {
                    if !nodes.contains(&node) || !nodes.contains(sibling) {
                        break;
                    }
                    node = bitcoin::TapNodeHash::from_node_hashes(node, *sibling);
                    nodes.insert(node);
                }
                let mut root =
                    bitcoin::TapNodeHash::from_script(&leaf.script, LeafVersion::TapScript);
                for sibling in &leaf.control.merkle_branch {
                    root = bitcoin::TapNodeHash::from_node_hashes(root, *sibling);
                }
                roots.insert(root);
            }
            if before == nodes.len() {
                break;
            }
        }
        if roots.len() != 1 || !roots.iter().all(|root| nodes.contains(root)) {
            return Err("sale.hidden_parent_branch".into());
        }
        Ok(leaves)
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
                    | TapSighashType::Single
                    | TapSighashType::AllPlusAnyoneCanPay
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
            .any(|(_, mode)| !matches!(mode, TapSighashType::Default | TapSighashType::All));
        if mixed {
            let mandatory = self.mandatory_keys()?;
            if !operations.iter().any(|(key, mode)| {
                mandatory.contains(key)
                    && matches!(mode, TapSighashType::Default | TapSighashType::All)
            }) {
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

    /// Explicit named-carrier disposal is a distinct authority, not a relaxation
    /// of `validate_modes`. A single indispensable wallet key signs SINGLE|ACP.
    pub(crate) fn validate_disposal_modes(
        &self,
        operations: &[(XOnlyPublicKey, TapSighashType)],
        input_sighash: Option<bitcoin::psbt::PsbtSighashType>,
    ) -> Result<(), String> {
        if operations.len() != 1
            || operations[0].1 != TapSighashType::SinglePlusAnyoneCanPay
            || !self.mandatory_keys()?.contains(&operations[0].0)
            || input_sighash.is_some_and(|s| s.to_u32() != 0x83)
        {
            return Err("sale.invalid_conditional_signature".into());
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
        for ((key, leaf), signature) in &psbt.inputs[index].tap_script_sigs {
            if *leaf == self.hash && self.keys.contains(key) {
                self.verify_signature(psbt, index, *key, signature)?;
            }
        }
        let mut stack = self.satisfaction(psbt, index)?;
        stack.push(self.script.as_bytes().to_vec());
        stack.push(self.control.serialize());
        // Retain original metadata and foreign records, including signatures.
        psbt.inputs[index].final_script_witness = Some(bitcoin::Witness::from_slice(&stack));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
