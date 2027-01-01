//! Scoped, one-shot authorizations for spending proven-clean unconfirmed wallet
//! change outputs without mutating global wallet classification.
//!
//! Unlike [`crate::cpfp`], an authorization produced here NEVER inserts into
//! `classified_outpoints` or relaxes ordinary coin selection / subsequent
//! signing. Every authorization is opaque, short-lived, bound to exact parent
//! `(txid, wtxid)` pairs, exact change `(outpoint, value, script_pubkey)`,
//! exact child PSBT bytes + signing options, exact wallet context, and an
//! explicit [`UnconfirmedChangeWitnessPolicy`] risk tier.
#[cfg(feature = "network")]
use crate::builder::{configured_esplora_client, SyncSleeper};
use crate::builder::{wasm_now_secs, ZincWallet};
#[cfg(feature = "network")]
use crate::cpfp::{
    authenticate_parent, json_read, own_witness, source_intervals, text_read, MAX_ANCESTORS,
    MAX_BODY, MAX_BYTES, MAX_DEPTH, MAX_ROOTS, MAX_TRANSACTIONS, MAX_VBYTES,
};
#[cfg(any(feature = "network", test))]
use crate::cpfp::{foreign_witness, has_envelope};
use crate::cpfp::{Context, LIFETIME};
use crate::wallet::SignOptions;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::psbt::Psbt;
#[cfg(any(feature = "network", test))]
use bitcoin::Transaction;
use bitcoin::{OutPoint, ScriptBuf, TxOut, Txid, Wtxid};
use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "network")]
use std::collections::{BTreeSet, HashMap};

#[cfg(test)]
mod tests;

fn stale() -> String {
    "unconfirmed_change.stale".into()
}
fn no_longer_pending() -> String {
    "unconfirmed_change.no_longer_pending".into()
}
fn unavailable() -> String {
    "unconfirmed_change.provenance_unavailable".into()
}
#[cfg(feature = "network")]
fn limit() -> String {
    "unconfirmed_change.resource_limit".into()
}
fn protected() -> String {
    "unconfirmed_change.protected".into()
}
fn foreign_sats() -> String {
    "unconfirmed_change.foreign_sats".into()
}
fn witness_refusal() -> String {
    "unconfirmed_change.envelope_capable_input".into()
}
#[cfg(feature = "network")]
fn rune_route() -> String {
    "unconfirmed_change.rune_route".into()
}
#[cfg(feature = "network")]
fn witness_changed() -> String {
    "unconfirmed_change.witness_changed".into()
}
fn child_mismatch() -> String {
    "unconfirmed_change.child_mismatch".into()
}

/// Explicit witness-verification risk tier for foreign inputs of unconfirmed
/// ancestors feeding a wallet change output.
///
/// Wallet-owned inputs of every unconfirmed ancestor ALWAYS require strict
/// [`crate::cpfp`] own-witness verification regardless of policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnconfirmedChangeWitnessPolicy {
    /// Existing `CPFP.md` rules only: empty-witness legacy P2PKH/P2PK/P2SH or
    /// complete single-leaf envelope-free Taproot script-path spends.
    Strict,
    /// `Strict`, plus verified foreign `SegWit` v0 P2WPKH / P2SH-P2WPKH inputs
    /// (observed ECDSA signature verified; both low-S and high-S checked for
    /// absence of Ord envelopes).
    ObservedSegwitV0,
    /// `ObservedSegwitV0`, plus verified foreign Taproot key-path spends
    /// (1-element Schnorr signature verified under its declared sighash type).
    ///
    /// Residual risk: a valid foreign P2TR key-path signature proves the
    /// observed spend is valid, but cannot prove that an alternative hidden
    /// script-path witness (for example, an inscription envelope with an Ord
    /// `pointer` targeting the change output) will not be mined under the same
    /// `txid` before confirmation.
    ObservedForeignWitness,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WitnessTierUsage {
    pub(crate) observed_segwit_v0: bool,
    pub(crate) observed_taproot_keypath: bool,
}

/// Immutable capture binding one unconfirmed wallet change output, one exact
/// child PSBT + signing options, one wallet/chain context, and one witness
/// policy tier. Cannot be constructed or deserialized by hosts.
///
/// ```compile_fail
/// let forged = zinc_core::unconfirmed_change::UnconfirmedChangeCapture {};
/// ```
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub struct UnconfirmedChangeCapture {
    context: Context,
    anchor: OutPoint,
    anchor_txout: TxOut,
    child_psbt_sha256: [u8; 32],
    policy: UnconfirmedChangeWitnessPolicy,
    network: bitcoin::Network,
    owned_scripts: HashSet<ScriptBuf>,
    captured_at: u64,
}

/// Opaque, short-lived, single-use authorization bound to exact ancestor
/// `(txid, wtxid)` pairs, exact change `(outpoint, value, script_pubkey)`,
/// exact child PSBT + options, wallet context, and witness policy.
///
/// Never serializable, never persisted, and never promoted into global
/// `classified_outpoints` or ordinary coin selection.
///
/// ```compile_fail
/// let forged = zinc_core::unconfirmed_change::VerifiedUnconfirmedChangeAuthorization {};
/// ```
pub struct VerifiedUnconfirmedChangeAuthorization {
    context: Context,
    anchor: OutPoint,
    anchor_txout: TxOut,
    child_psbt_sha256: [u8; 32],
    policy: UnconfirmedChangeWitnessPolicy,
    parent_wtxid: Wtxid,
    ancestor_witnesses: BTreeMap<Txid, Wtxid>,
    usage: WitnessTierUsage,
    captured_at: u64,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    revalidated_at: u64,
}

impl VerifiedUnconfirmedChangeAuthorization {
    /// Exact unconfirmed change outpoint authorized for this child PSBT.
    pub fn anchor(&self) -> OutPoint {
        self.anchor
    }

    /// Exact satoshi value of the authorized change output.
    pub fn value_sats(&self) -> u64 {
        self.anchor_txout.value.to_sat()
    }

    /// Exact scriptPubKey of the authorized change output.
    pub fn script_pubkey(&self) -> &ScriptBuf {
        &self.anchor_txout.script_pubkey
    }

    /// Policy tier that authorized this proof.
    pub fn policy(&self) -> UnconfirmedChangeWitnessPolicy {
        self.policy
    }

    /// Parent transaction `txid` creating `anchor`.
    pub fn parent_txid(&self) -> Txid {
        self.anchor.txid
    }

    /// Exact observed witness-committed `wtxid` of the parent transaction.
    pub fn parent_wtxid(&self) -> Wtxid {
        self.parent_wtxid
    }

    /// Exact `(txid, wtxid)` map for every unconfirmed ancestor in the verified closure.
    pub fn ancestor_witnesses(&self) -> &BTreeMap<Txid, Wtxid> {
        &self.ancestor_witnesses
    }

    /// True if any foreign `SegWit` v0 input relied on `ObservedSegwitV0` or higher.
    pub fn used_observed_segwit_v0(&self) -> bool {
        self.usage.observed_segwit_v0
    }

    /// True if any foreign P2TR key-path input relied on `ObservedForeignWitness`.
    pub fn used_observed_taproot_keypath(&self) -> bool {
        self.usage.observed_taproot_keypath
    }

    /// True when any foreign ancestor input used conditional observed-witness evidence.
    pub fn is_observed_foreign_witness(&self) -> bool {
        self.usage.observed_segwit_v0 || self.usage.observed_taproot_keypath
    }

    /// SHA-256 hex digest binding the exact authorized child PSBT and signing options.
    pub fn child_psbt_sha256_hex(&self) -> String {
        hex::encode(self.child_psbt_sha256)
    }

    fn is_fresh(&self) -> bool {
        let now = wasm_now_secs();
        self.captured_at <= now && now - self.captured_at <= LIFETIME
    }

    /// Live pre-sign revalidation of freshness, chain tip, unspent status of
    /// `anchor`, and exact `(txid, wtxid)` identity of every unconfirmed
    /// ancestor immediately before signing.
    #[cfg(feature = "network")]
    pub async fn revalidate(&mut self, esplora_url: &str) -> Result<(), String> {
        if !self.is_fresh() {
            return Err(stale());
        }
        let chain = configured_esplora_client(esplora_url).map_err(|_| unavailable())?;
        let height: u32 = text_read(&chain, "/blocks/tip/height")
            .await
            .map_err(|_| unavailable())?
            .trim()
            .parse()
            .map_err(|_| unavailable())?;
        let tip = text_read(&chain, &format!("/block-height/{}", self.context.height))
            .await
            .map_err(|_| unavailable())?;
        if height < self.context.height
            || height > self.context.height.saturating_add(2)
            || tip.trim() != self.context.tip.to_string()
        {
            return Err(stale());
        }

        let parent_status: esplora_client::TxStatus =
            json_read(&chain, &format!("/tx/{}/status", self.anchor.txid))
                .await
                .map_err(|_| unavailable())?;
        if parent_status.confirmed {
            return Err(no_longer_pending());
        }

        let outspend: esplora_client::OutputStatus = json_read(
            &chain,
            &format!("/tx/{}/outspend/{}", self.anchor.txid, self.anchor.vout),
        )
        .await
        .map_err(|_| unavailable())?;
        if outspend.spent || outspend.txid.is_some() || outspend.vin.is_some() {
            return Err(no_longer_pending());
        }

        // Re-authenticate every unconfirmed ancestor's exact (txid, wtxid) live.
        for (&txid, &expected_wtxid) in &self.ancestor_witnesses {
            let raw = chain
                .get_bounded_bytes(&format!("/tx/{txid}/raw"), MAX_BODY)
                .await
                .map_err(|_| unavailable())?
                .ok_or_else(unavailable)?;
            let tx = authenticate_parent(&raw, txid).map_err(|_| unavailable())?;
            if tx.compute_wtxid() != expected_wtxid {
                return Err(witness_changed());
            }
            if txid == self.anchor.txid
                && tx.output.get(self.anchor.vout as usize) != Some(&self.anchor_txout)
            {
                return Err(unavailable());
            }
        }

        if !self.is_fresh() {
            return Err(stale());
        }
        self.revalidated_at = wasm_now_secs();
        Ok(())
    }
}

/// Deterministic SHA-256 commitment binding an exact PSBT v0 and `SignOptions`.
pub(crate) fn canonical_child_binding(
    psbt_base64: &str,
    options: Option<&SignOptions>,
) -> Result<[u8; 32], String> {
    use base64::Engine;
    use bitcoin::hashes::HashEngine;

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(psbt_base64.trim())
        .map_err(|_| child_mismatch())?;
    let psbt = Psbt::deserialize(&bytes).map_err(|_| child_mismatch())?;
    if psbt.version != 0 {
        return Err(child_mismatch());
    }
    let canonical_psbt = psbt.serialize();

    let mut engine = sha256::Hash::engine();
    engine.input(b"zinc.unconfirmed_change.child.v1\0");
    engine.input(&(canonical_psbt.len() as u64).to_le_bytes());
    engine.input(&canonical_psbt);

    if let Some(opts) = options {
        engine.input(&[1]);
        match &opts.sign_inputs {
            Some(indices) => {
                engine.input(&[1]);
                engine.input(&(indices.len() as u64).to_le_bytes());
                for &idx in indices {
                    engine.input(&(idx as u64).to_le_bytes());
                }
            }
            None => engine.input(&[0]),
        }
        match &opts.signing_addresses {
            Some(addrs) => {
                engine.input(&[1]);
                let mut sorted: Vec<(usize, &str)> = addrs
                    .iter()
                    .map(|c| (c.input_index, c.address.as_str()))
                    .collect();
                sorted.sort_unstable();
                engine.input(&(sorted.len() as u64).to_le_bytes());
                for (idx, addr) in sorted {
                    engine.input(&(idx as u64).to_le_bytes());
                    engine.input(&(addr.len() as u64).to_le_bytes());
                    engine.input(addr.as_bytes());
                }
            }
            None => engine.input(&[0]),
        }
        match opts.sighash {
            Some(s) => engine.input(&[1, s]),
            None => engine.input(&[0]),
        }
        engine.input(&[u8::from(opts.finalize)]);
    } else {
        engine.input(&[0]);
    }

    Ok(sha256::Hash::from_engine(engine).to_byte_array())
}

fn map_context_error(error: String) -> String {
    match error.as_str() {
        "cpfp.anchor_stale" => stale(),
        "cpfp.anchor_envelope_capable_input" => witness_refusal(),
        _ => unavailable(),
    }
}

#[cfg(feature = "network")]
fn map_cpfp_error(error: String) -> String {
    match error.as_str() {
        "cpfp.anchor_stale" => stale(),
        "cpfp.anchor_no_longer_pending" => no_longer_pending(),
        "cpfp.anchor_resource_limit" => limit(),
        "cpfp.anchor_protected" => protected(),
        "cpfp.anchor_foreign_sats" => foreign_sats(),
        "cpfp.anchor_envelope_capable_input" => witness_refusal(),
        "cpfp.anchor_rune_route" => rune_route(),
        _ => unavailable(),
    }
}

impl ZincWallet {
    /// Capture a scoped, child-PSBT-bound unconfirmed-change authorization
    /// before performing asynchronous Esplora + Ord provenance resolution.
    ///
    /// Neither the capture nor its resolved authorization mutates global
    /// `classified_outpoints` or ordinary coin selection.
    pub fn capture_unconfirmed_change_authorization(
        &self,
        anchor: OutPoint,
        child_psbt_base64: &str,
        options: Option<&SignOptions>,
        policy: UnconfirmedChangeWitnessPolicy,
    ) -> Result<UnconfirmedChangeCapture, String> {
        use base64::Engine;

        if !self.signer.is_seed() {
            return Err(unavailable());
        }
        let context = Context::capture(self).map_err(map_context_error)?;

        // Confirm `anchor` is currently an unconfirmed, unspent wallet UTXO.
        let unspent = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet))
            .find(|utxo| utxo.outpoint == anchor)
            .ok_or_else(unavailable)?;
        if unspent.chain_position.is_confirmed() {
            return Err(no_longer_pending());
        }
        let anchor_txout = unspent.txout;
        if !self.owns_output_script(&anchor_txout.script_pubkey) {
            return Err(foreign_sats());
        }

        // Refuse immediately if wallet state already knows `anchor` is protected.
        if self
            .inscriptions
            .iter()
            .any(|i| i.satpoint.outpoint == anchor)
            || self
                .outpoint_runes
                .get(&anchor)
                .is_some_and(|r| !r.is_empty())
            || self.rare_sat_outpoints.contains_key(&anchor)
        {
            return Err(protected());
        }

        // Bind to exact child PSBT and confirm `anchor` is actually selected with matching TxOut.
        let child_bytes = base64::engine::general_purpose::STANDARD
            .decode(child_psbt_base64.trim())
            .map_err(|_| child_mismatch())?;
        let child_psbt = Psbt::deserialize(&child_bytes).map_err(|_| child_mismatch())?;
        if child_psbt.version != 0 {
            return Err(child_mismatch());
        }
        let selected_indices = self
            .selected_signing_inputs(&child_psbt, options)
            .map_err(|_| child_mismatch())?;
        let mut matched_anchor = false;
        for &idx in &selected_indices {
            if child_psbt.unsigned_tx.input[idx].previous_output == anchor {
                let prevout = child_psbt.spend_utxo(idx).map_err(|_| child_mismatch())?;
                if prevout != &anchor_txout {
                    return Err(child_mismatch());
                }
                matched_anchor = true;
            }
        }
        if !matched_anchor {
            return Err(child_mismatch());
        }

        let child_psbt_sha256 = canonical_child_binding(child_psbt_base64, options)?;

        // Snapshot wallet-owned scripts visible in the wallet's local tx graph and active UTXOs.
        let mut owned_scripts = HashSet::new();
        owned_scripts.insert(anchor_txout.script_pubkey.clone());
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            for utxo in self.current_unspent(wallet) {
                if self.owns_output_script(&utxo.txout.script_pubkey) {
                    owned_scripts.insert(utxo.txout.script_pubkey);
                }
            }
            for tx_node in wallet.tx_graph().full_txs() {
                for out in &tx_node.tx.output {
                    if self.owns_output_script(&out.script_pubkey) {
                        owned_scripts.insert(out.script_pubkey.clone());
                    }
                }
            }
        }

        Ok(UnconfirmedChangeCapture {
            context,
            anchor,
            anchor_txout,
            child_psbt_sha256,
            policy,
            network: self.network(),
            owned_scripts,
            captured_at: wasm_now_secs(),
        })
    }

    /// Validate a slice of authorizations against the current wallet context
    /// and a specific child PSBT + signing options, returning the ephemeral
    /// `(OutPoint -> TxOut)` map for that single operation only.
    pub(crate) fn verify_unconfirmed_change_authorizations_for_child(
        &self,
        psbt_base64: &str,
        options: Option<&SignOptions>,
        authorizations: &[VerifiedUnconfirmedChangeAuthorization],
    ) -> Result<BTreeMap<OutPoint, TxOut>, String> {
        if authorizations.is_empty() {
            return Ok(BTreeMap::new());
        }
        let current_context = Context::capture(self).map_err(map_context_error)?;
        let expected_binding = canonical_child_binding(psbt_base64, options)?;
        let mut ephemeral = BTreeMap::new();

        for auth in authorizations {
            if current_context != auth.context || !auth.is_fresh() {
                return Err(stale());
            }
            if auth.child_psbt_sha256 != expected_binding {
                return Err(child_mismatch());
            }
            if self
                .inscriptions
                .iter()
                .any(|i| i.satpoint.outpoint == auth.anchor)
                || self
                    .outpoint_runes
                    .get(&auth.anchor)
                    .is_some_and(|r| !r.is_empty())
                || self.rare_sat_outpoints.contains_key(&auth.anchor)
            {
                return Err(protected());
            }
            let current_utxo = std::iter::once(&self.vault_wallet)
                .chain(self.payment_wallet.iter())
                .flat_map(|w| self.current_unspent(w))
                .find(|u| u.outpoint == auth.anchor)
                .ok_or_else(no_longer_pending)?;
            if current_utxo.chain_position.is_confirmed() || current_utxo.txout != auth.anchor_txout
            {
                return Err(no_longer_pending());
            }
            if ephemeral
                .insert(auth.anchor, auth.anchor_txout.clone())
                .is_some()
            {
                return Err(child_mismatch());
            }
        }
        Ok(ephemeral)
    }

    /// Sign a single PSBT consuming one-shot unconfirmed-change authorizations
    /// by value. Never mutates global `classified_outpoints` or coin selection.
    pub fn sign_psbt_with_unconfirmed_change(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        authorizations: Vec<VerifiedUnconfirmedChangeAuthorization>,
    ) -> Result<String, String> {
        let ephemeral = self.verify_unconfirmed_change_authorizations_for_child(
            psbt_base64,
            options.as_ref(),
            &authorizations,
        )?;
        // Authorizations are consumed by value here and dropped when this call returns.
        drop(authorizations);
        self.sign_psbt_with_policy_and_batch_outputs(psbt_base64, options, false, &ephemeral)
    }
}

/// Verify a foreign `SegWit` v0 (`P2WPKH` or `P2SH-P2WPKH`) observed input witness.
///
/// Checks exact script/pubkey commitment, exact scriptSig, verifies the actual
/// ECDSA signature under its declared sighash type (`All`, `Single`,
/// `AllPlusAnyoneCanPay`, `SinglePlusAnyoneCanPay`), and checks both low-S and
/// high-S DER encodings against Ord envelope bytes.
#[cfg(any(feature = "network", test))]
pub(crate) fn foreign_segwit_v0_witness(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<(), String> {
    use bitcoin::sighash::SighashCache;
    use bitcoin::EcdsaSighashType;

    let input = tx.input.get(index).ok_or_else(witness_refusal)?;
    let prevout = prevouts.get(index).ok_or_else(witness_refusal)?;
    let script = &prevout.script_pubkey;
    let stack = input.witness.to_vec();
    if stack.len() != 2 {
        return Err(witness_refusal());
    }
    let key = bitcoin::PublicKey::from_slice(&stack[1]).map_err(|_| witness_refusal())?;
    let redeem = ScriptBuf::new_p2wpkh(&key.wpubkey_hash().map_err(|_| witness_refusal())?);
    let nested = script.is_p2sh() && redeem.to_p2sh() == *script;
    if *script != redeem && !nested {
        return Err(witness_refusal());
    }
    let expected_script_sig = if nested {
        bitcoin::script::Builder::new()
            .push_slice(
                bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec())
                    .map_err(|_| witness_refusal())?,
            )
            .into_script()
    } else {
        ScriptBuf::new()
    };
    if input.script_sig != expected_script_sig {
        return Err(witness_refusal());
    }
    let sig = bitcoin::ecdsa::Signature::from_slice(&stack[0]).map_err(|_| witness_refusal())?;
    if !matches!(
        sig.sighash_type,
        EcdsaSighashType::All
            | EcdsaSighashType::Single
            | EcdsaSighashType::AllPlusAnyoneCanPay
            | EcdsaSighashType::SinglePlusAnyoneCanPay
    ) {
        return Err(witness_refusal());
    }
    if matches!(
        sig.sighash_type,
        EcdsaSighashType::Single | EcdsaSighashType::SinglePlusAnyoneCanPay
    ) && index >= tx.output.len()
    {
        return Err(witness_refusal());
    }
    let hash = SighashCache::new(tx)
        .p2wpkh_signature_hash(index, &redeem, prevout.value, sig.sighash_type)
        .map_err(|_| witness_refusal())?;
    let mut normalized = sig.signature;
    normalized.normalize_s();
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    secp.verify_ecdsa(
        &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
        &normalized,
        &key.inner,
    )
    .map_err(|_| witness_refusal())?;

    // Check both low-S and high-S DER encodings against Ord envelope markers.
    let mut compact = normalized.serialize_compact();
    let opposite_s = bitcoin::secp256k1::SecretKey::from_slice(&compact[32..])
        .map_err(|_| witness_refusal())?
        .negate()
        .secret_bytes();
    compact[32..].copy_from_slice(&opposite_s);
    let opposite = bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact)
        .map_err(|_| witness_refusal())?;
    let sighash_byte = sig.sighash_type.to_u32() as u8;
    for signature in [normalized, opposite] {
        let mut bytes = signature.serialize_der().to_vec();
        bytes.push(sighash_byte);
        if has_envelope(bitcoin::Script::from_bytes(&bytes)) {
            return Err(witness_refusal());
        }
    }
    Ok(())
}

/// Verify a foreign Taproot key-path observed input witness (1-element Schnorr
/// signature, empty scriptSig, no annex, valid signature under declared
/// sighash type including `0x83` `SIGHASH_SINGLE|ANYONECANPAY`).
///
/// Explicitly rejects script-path spends (`stack.len() != 1`) so an observed
/// Tapscript inscription reveal (including one with an Ord `pointer`) can never
/// pass here.
#[cfg(any(feature = "network", test))]
pub(crate) fn foreign_p2tr_keypath_witness(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<(), String> {
    use bitcoin::sighash::{Prevouts, SighashCache};
    use bitcoin::TapSighashType;

    let input = tx.input.get(index).ok_or_else(witness_refusal)?;
    let prevout = prevouts.get(index).ok_or_else(witness_refusal)?;
    let script = &prevout.script_pubkey;
    if !script.is_p2tr() || !input.script_sig.is_empty() {
        return Err(witness_refusal());
    }
    let stack = input.witness.to_vec();
    if stack.len() != 1 {
        return Err(witness_refusal());
    }
    let sig = bitcoin::taproot::Signature::from_slice(&stack[0]).map_err(|_| witness_refusal())?;
    if !matches!(
        sig.sighash_type,
        TapSighashType::Default
            | TapSighashType::All
            | TapSighashType::Single
            | TapSighashType::AllPlusAnyoneCanPay
            | TapSighashType::SinglePlusAnyoneCanPay
    ) {
        return Err(witness_refusal());
    }
    let hash = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(index, &Prevouts::All(prevouts), sig.sighash_type)
        .map_err(|_| witness_refusal())?;
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
        .map_err(|_| witness_refusal())?;
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    secp.verify_schnorr(
        &sig.signature,
        &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
        &key,
    )
    .map_err(|_| witness_refusal())
}

/// Evaluate one foreign ancestor input witness under `policy`, recording if an
/// observed-witness fallback tier was required.
#[cfg(any(feature = "network", test))]
pub(crate) fn verify_foreign_witness_for_policy(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    policy: UnconfirmedChangeWitnessPolicy,
    usage: &mut WitnessTierUsage,
) -> Result<(), String> {
    let input = tx.input.get(index).ok_or_else(witness_refusal)?;
    let prevout = prevouts.get(index).ok_or_else(witness_refusal)?;

    if foreign_witness(input, prevout).is_ok() {
        return Ok(());
    }
    match policy {
        UnconfirmedChangeWitnessPolicy::Strict => Err(witness_refusal()),
        UnconfirmedChangeWitnessPolicy::ObservedSegwitV0 => {
            foreign_segwit_v0_witness(tx, index, prevouts)?;
            usage.observed_segwit_v0 = true;
            Ok(())
        }
        UnconfirmedChangeWitnessPolicy::ObservedForeignWitness => {
            if foreign_segwit_v0_witness(tx, index, prevouts).is_ok() {
                usage.observed_segwit_v0 = true;
                return Ok(());
            }
            foreign_p2tr_keypath_witness(tx, index, prevouts)?;
            usage.observed_taproot_keypath = true;
            Ok(())
        }
    }
}

impl UnconfirmedChangeCapture {
    #[cfg(feature = "network")]
    fn is_fresh(&self) -> bool {
        let now = wasm_now_secs();
        self.captured_at <= now && now - self.captured_at <= LIFETIME
    }

    /// Resolve configured Esplora + Ord provenance outside the wallet lock.
    #[cfg(feature = "network")]
    pub async fn resolve(
        self,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<VerifiedUnconfirmedChangeAuthorization, String> {
        use esplora_client::Sleeper;
        let timeout = Box::pin(SyncSleeper::sleep(std::time::Duration::from_secs(LIFETIME)));
        match futures_util::future::select(
            Box::pin(self.resolve_inner(ord_url, esplora_url)),
            timeout,
        )
        .await
        {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err(stale()),
        }
    }

    #[cfg(feature = "network")]
    #[allow(clippy::too_many_lines)]
    async fn resolve_inner(
        self,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<VerifiedUnconfirmedChangeAuthorization, String> {
        if !self.is_fresh() {
            return Err(stale());
        }
        let chain = configured_esplora_client(esplora_url).map_err(|_| unavailable())?;
        let ord = crate::ordinals::OrdClient::new(ord_url.to_owned());

        // 1. Verify chain tip freshness, genesis, and Ord indexing height >= chain tip.
        let height: u32 = text_read(&chain, "/blocks/tip/height")
            .await
            .map_err(|_| unavailable())?
            .trim()
            .parse()
            .map_err(|_| unavailable())?;
        let tip = text_read(&chain, &format!("/block-height/{}", self.context.height))
            .await
            .map_err(|_| unavailable())?;
        if height < self.context.height
            || height > self.context.height.saturating_add(2)
            || tip.trim() != self.context.tip.to_string()
            || text_read(&chain, "/block-height/0")
                .await
                .map_err(|_| unavailable())?
                .trim()
                != bitcoin::blockdata::constants::genesis_block(self.network)
                    .block_hash()
                    .to_string()
        {
            return Err(stale());
        }
        let ord_height = ord
            .get_bounded_cpfp_height()
            .await
            .map_err(|_| unavailable())?;
        if ord_height < height {
            return Err(unavailable());
        }

        // Verify `anchor` itself is currently unspent on Esplora.
        let anchor_outspend: esplora_client::OutputStatus = json_read(
            &chain,
            &format!("/tx/{}/outspend/{}", self.anchor.txid, self.anchor.vout),
        )
        .await
        .map_err(|_| unavailable())?;
        if anchor_outspend.spent || anchor_outspend.txid.is_some() || anchor_outspend.vin.is_some()
        {
            return Err(no_longer_pending());
        }

        // 2. Walk the bounded unconfirmed ancestor DAG starting from `anchor`.
        // Each queue item is `(outpoint, path, contributes_to_anchor)`.
        let mut transactions: BTreeMap<Txid, Transaction> = BTreeMap::new();
        let mut unconfirmed: BTreeSet<Txid> = BTreeSet::new();
        let mut confirmed: BTreeSet<Txid> = BTreeSet::new();
        let mut ancestor_witnesses: BTreeMap<Txid, Wtxid> = BTreeMap::new();
        let mut spends: BTreeMap<OutPoint, (Txid, usize)> = BTreeMap::new();
        let mut all_confirmed_roots: BTreeMap<OutPoint, TxOut> = BTreeMap::new();
        let mut contributing_roots: BTreeMap<OutPoint, TxOut> = BTreeMap::new();
        let mut bytes: usize = 0;
        let mut vbytes: usize = 0;
        let mut usage = WitnessTierUsage::default();
        let mut seen_nodes: HashMap<OutPoint, bool> = HashMap::new();
        let mut verified_tx_witnesses: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<(OutPoint, Vec<Txid>, bool)> = vec![(self.anchor, Vec::new(), true)];

        while let Some((outpoint, path, contributes)) = queue.pop() {
            if !self.is_fresh() {
                return Err(stale());
            }
            if path.contains(&outpoint.txid) {
                return Err(unavailable());
            }
            if path.len() > MAX_DEPTH {
                return Err(limit());
            }
            if let Some(&prev_contributes) = seen_nodes.get(&outpoint) {
                if prev_contributes || !contributes {
                    continue;
                }
            }
            seen_nodes.insert(outpoint, contributes);

            // Fetch & authenticate the live raw tx bytes from Esplora so we capture the actual wtxid.
            if !transactions.contains_key(&outpoint.txid) {
                if transactions.len() >= MAX_TRANSACTIONS {
                    return Err(limit());
                }
                let remaining = MAX_BYTES.checked_sub(bytes).ok_or_else(limit)?;
                let raw = chain
                    .get_bounded_bytes(
                        &format!("/tx/{}/raw", outpoint.txid),
                        MAX_BODY.min(remaining),
                    )
                    .await
                    .map_err(|_| unavailable())?
                    .ok_or_else(unavailable)?;
                bytes = bytes
                    .checked_add(raw.len())
                    .filter(|n| *n <= MAX_BYTES)
                    .ok_or_else(limit)?;
                let tx = authenticate_parent(&raw, outpoint.txid).map_err(map_cpfp_error)?;
                transactions.insert(outpoint.txid, tx);
            }

            let status: esplora_client::TxStatus =
                json_read(&chain, &format!("/tx/{}/status", outpoint.txid))
                    .await
                    .map_err(|_| unavailable())?;
            if status.confirmed {
                if outpoint == self.anchor {
                    return Err(no_longer_pending());
                }
                // Confirmed root reached.
                let h = status.block_height.ok_or_else(unavailable)?;
                let bhash = status.block_hash.ok_or_else(unavailable)?;
                if h > height
                    || h > ord_height
                    || text_read(&chain, &format!("/block-height/{h}"))
                        .await
                        .map_err(|_| unavailable())?
                        .trim()
                        != bhash.to_string()
                {
                    return Err(unavailable());
                }
                confirmed.insert(outpoint.txid);
                let prevout = transactions[&outpoint.txid]
                    .output
                    .get(outpoint.vout as usize)
                    .ok_or_else(unavailable)?
                    .clone();
                if contributes && !self.owned_scripts.contains(&prevout.script_pubkey) {
                    return Err(foreign_sats());
                }
                all_confirmed_roots.insert(outpoint, prevout.clone());
                if contributes {
                    contributing_roots.insert(outpoint, prevout);
                }
                if all_confirmed_roots.len() > MAX_ROOTS {
                    return Err(limit());
                }
                continue;
            }

            // Unconfirmed ancestor transaction.
            let tx = transactions[&outpoint.txid].clone();
            if unconfirmed.insert(outpoint.txid) {
                if unconfirmed.len() > MAX_ANCESTORS {
                    return Err(limit());
                }
                vbytes = vbytes
                    .checked_add(tx.vsize())
                    .filter(|n| *n <= MAX_VBYTES)
                    .ok_or_else(limit)?;
                ancestor_witnesses.insert(outpoint.txid, tx.compute_wtxid());
            }

            let output = tx
                .output
                .get(outpoint.vout as usize)
                .ok_or_else(unavailable)?;
            if outpoint == self.anchor && output != &self.anchor_txout {
                return Err(unavailable());
            }
            if contributes && !self.owned_scripts.contains(&output.script_pubkey) {
                return Err(foreign_sats());
            }

            // Fetch and authenticate every input's previous transaction and outspend.
            let mut prevouts = Vec::with_capacity(tx.input.len());
            for (index, input) in tx.input.iter().enumerate() {
                let op = input.previous_output;
                if let Some(old) = spends.insert(op, (outpoint.txid, index)) {
                    if old != (outpoint.txid, index) {
                        return Err(unavailable());
                    }
                }
                if !transactions.contains_key(&op.txid) {
                    if transactions.len() >= MAX_TRANSACTIONS {
                        return Err(limit());
                    }
                    let remaining = MAX_BYTES.checked_sub(bytes).ok_or_else(limit)?;
                    let raw = chain
                        .get_bounded_bytes(&format!("/tx/{}/raw", op.txid), MAX_BODY.min(remaining))
                        .await
                        .map_err(|_| unavailable())?
                        .ok_or_else(unavailable)?;
                    bytes = bytes
                        .checked_add(raw.len())
                        .filter(|n| *n <= MAX_BYTES)
                        .ok_or_else(limit)?;
                    let parent = authenticate_parent(&raw, op.txid).map_err(map_cpfp_error)?;
                    transactions.insert(op.txid, parent);
                }
                let prevout = transactions[&op.txid]
                    .output
                    .get(op.vout as usize)
                    .ok_or_else(unavailable)?
                    .clone();
                let spend: esplora_client::OutputStatus =
                    json_read(&chain, &format!("/tx/{}/outspend/{}", op.txid, op.vout))
                        .await
                        .map_err(|_| unavailable())?;
                if !spend.spent
                    || spend.txid != Some(outpoint.txid)
                    || spend.vin != Some(index as u64)
                {
                    return Err(unavailable());
                }
                prevouts.push(prevout);
            }

            // Compute FIFO sat intervals for this output (when it contributes to `anchor`).
            let intervals = if contributes {
                let set = source_intervals(&tx, &prevouts, outpoint.vout as usize)
                    .map_err(map_cpfp_error)?;
                if set
                    .iter()
                    .any(|&i| !self.owned_scripts.contains(&prevouts[i].script_pubkey))
                {
                    return Err(foreign_sats());
                }
                set
            } else {
                BTreeSet::new()
            };

            // Verify every input witness of this ancestor once.
            if verified_tx_witnesses.insert(outpoint.txid) {
                for (index, prevout) in prevouts.iter().enumerate() {
                    if self.owned_scripts.contains(&prevout.script_pubkey) {
                        own_witness(&tx, index, &prevouts).map_err(map_cpfp_error)?;
                    } else {
                        verify_foreign_witness_for_policy(
                            &tx,
                            index,
                            &prevouts,
                            self.policy,
                            &mut usage,
                        )?;
                    }
                }
            }

            // Enqueue every parent input: contributing inputs propagate `contributes = true`,
            // non-contributing inputs are still resolved to confirmed roots for full
            // Runestone conservation & inscription/rare-sat trace verification.
            let mut next_path = path.clone();
            next_path.push(outpoint.txid);
            for (index, input) in tx.input.iter().enumerate() {
                let input_contributes = contributes && intervals.contains(&index);
                queue.push((input.previous_output, next_path.clone(), input_contributes));
            }
        }

        if contributing_roots.is_empty() || all_confirmed_roots.is_empty() {
            return Err(unavailable());
        }

        // 3. Verify contributing roots are 100% asset-free on Ord.
        if !ord
            .verify_clean_cpfp_roots(&contributing_roots, self.network)
            .await
            .map_err(|_| unavailable())?
        {
            return Err(protected());
        }

        // 4. Resolve full Ord assets across ALL confirmed roots (wallet + foreign)
        // so Runestone conservation and sat-flow tracing have complete inputs.
        let all_root_utxos: Vec<(String, u64)> = all_confirmed_roots
            .iter()
            .map(|(op, out)| (op.to_string(), out.value.to_sat()))
            .collect();
        let all_root_scripts: HashMap<String, ScriptBuf> = all_confirmed_roots
            .iter()
            .map(|(op, out)| (op.to_string(), out.script_pubkey.clone()))
            .collect();
        let assets = ord
            .clone()
            .with_bounded_ancestry_assets()
            .resolve_assets_for_owned_utxos(&all_root_utxos, &all_root_scripts, self.network)
            .await
            .map_err(|_| unavailable())?;

        // Belt-and-suspenders: contributing roots must have zero protected assets in ResolvedAssets too.
        if contributing_roots
            .keys()
            .any(|op| assets.protected_outpoints.contains(op))
            || assets
                .outpoint_runes
                .values()
                .flatten()
                .any(|(id, _)| !assets.rune_infos.contains_key(id))
            || assets.protected_outpoints.iter().any(|op| {
                !assets.outpoint_runes.contains_key(op)
                    && !assets.rare_sat_outpoints.contains_key(op)
                    && !assets
                        .inscriptions
                        .iter()
                        .any(|i| i.satpoint.outpoint == *op)
            })
        {
            return Err(protected());
        }

        // 5. Build authenticated AncestryEvidence and run exact sat-flow + Runestone tracing.
        let evidence = crate::ancestry::AncestryEvidence::from_verified_dag(
            transactions,
            all_confirmed_roots,
            unconfirmed,
            confirmed,
            spends,
        );
        let anchor_targets: BTreeMap<OutPoint, TxOut> =
            [(self.anchor, self.anchor_txout.clone())].into();

        // Confirm zero inscriptions and zero rare sats from ANY root reach `anchor`.
        for inscription in &assets.inscriptions {
            if evidence
                .trace(
                    inscription.satpoint.outpoint,
                    inscription.satpoint.offset,
                    &anchor_targets,
                )
                .map_err(|_| protected())?
                .is_some()
            {
                return Err(protected());
            }
        }
        for (op, summary) in &assets.rare_sat_outpoints {
            for sat in &summary.sats {
                if evidence
                    .trace(*op, sat.offset, &anchor_targets)
                    .map_err(|_| protected())?
                    .is_some()
                {
                    return Err(protected());
                }
            }
        }

        // Unconditionally trace Runestones across the entire unconfirmed DAG:
        // rejects cenotaphs, etchings, mints, burns, overflows, and any Rune landing on `anchor`.
        let allocations = evidence
            .trace_runes(&assets.outpoint_runes, &anchor_targets)
            .map_err(|_| rune_route())?;
        if allocations.contains_key(&self.anchor) {
            return Err(rune_route());
        }

        // 6. Final freshness, tip, unspent, and exact (txid, wtxid) revalidation.
        let parent_wtxid = *ancestor_witnesses
            .get(&self.anchor.txid)
            .ok_or_else(unavailable)?;
        let mut auth = VerifiedUnconfirmedChangeAuthorization {
            context: self.context,
            anchor: self.anchor,
            anchor_txout: self.anchor_txout,
            child_psbt_sha256: self.child_psbt_sha256,
            policy: self.policy,
            parent_wtxid,
            ancestor_witnesses,
            usage,
            captured_at: self.captured_at,
            revalidated_at: 0,
        };
        auth.revalidate(esplora_url).await?;
        Ok(auth)
    }
}
