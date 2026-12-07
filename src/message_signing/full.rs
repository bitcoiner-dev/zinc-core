//! Full BIP-322 proofs and explicitly selected, offline proofs of funds.
//!
//! This domain constructs its own virtual transaction. It does not accept a
//! caller PSBT, and cannot authorize or broadcast an ordinary spend. A funds
//! proof establishes control, not completeness or current unspent state.

use super::{
    virtual_transactions, MessageEncoding, MessageSigningError as Error, TemporaryKeypair,
    TemporarySecret, MAX_MESSAGE_BYTES,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{
    absolute, consensus,
    hashes::Hash,
    key::TapTweak,
    script::{Builder, Instruction, PushBytesBuf},
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    transaction, Address, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, str::FromStr};

pub const MAX_SELECTED_OUTPUTS: usize = 8;
const MAX_ENCODED_PROOF: usize = 32_768;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FullProofScheme {
    Bip322Full,
    ProofOfFunds,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum FullProofFormat {
    #[serde(rename = "prefixed")]
    Prefixed,
}

/// Additional outpoints are explicit and ordered. They never contain caller
/// amounts, paths, descriptors or prevout scripts. Those come from the wallet.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FullMessageRequestV1 {
    pub version: u8,
    pub scheme: FullProofScheme,
    pub address: String,
    pub message: String,
    pub encoding: MessageEncoding,
    pub format: FullProofFormat,
    #[serde(default)]
    pub tx_version: i32,
    #[serde(default)]
    pub lock_time: u32,
    #[serde(default)]
    pub sequence: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_outpoints: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

impl FullMessageRequestV1 {
    pub fn validate(&self, network: bitcoin::Network) -> Result<Address, Error> {
        if self.version != 1
            || self.message.len() > MAX_MESSAGE_BYTES
            || self.address.len() > 160
            || ![0, 2].contains(&self.tx_version)
        {
            return Err(Error::InvalidRequest);
        }
        let address = Address::from_str(&self.address)
            .map_err(|_| Error::InvalidRequest)?
            .require_network(network)
            .map_err(|_| Error::InvalidRequest)?;
        let script = address.script_pubkey();
        if !script.is_p2pkh() && !script.is_p2sh() && !script.is_p2wpkh() && !script.is_p2tr() {
            return Err(Error::UnsupportedScript);
        }
        match self.scheme {
            FullProofScheme::Bip322Full => {
                if self.selected_outpoints.is_some() || self.purpose.is_some() {
                    return Err(Error::InvalidSelection);
                }
            }
            FullProofScheme::ProofOfFunds => {
                let selection = self
                    .selected_outpoints
                    .as_ref()
                    .ok_or(Error::InvalidSelection)?;
                if selection.is_empty() || selection.len() > MAX_SELECTED_OUTPUTS {
                    return Err(Error::InvalidSelection);
                }
                let mut seen = BTreeSet::new();
                for text in selection {
                    let op = OutPoint::from_str(text).map_err(|_| Error::InvalidSelection)?;
                    if op.is_null() || op.to_string() != *text || !seen.insert(op) {
                        return Err(Error::InvalidSelection);
                    }
                }
                let purpose = self.purpose.as_ref().ok_or(Error::InvalidSelection)?;
                if purpose.trim().is_empty() || purpose.len() > 256 {
                    return Err(Error::InvalidSelection);
                }
            }
        }
        Ok(address)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DisclosedOutputV1 {
    pub outpoint: String,
    pub address: String,
    pub value_sats: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FullProofVerificationV1 {
    pub lock_time: u32,
    pub sequence: u32,
    pub selected_outputs: Vec<DisclosedOutputV1>,
    /// Always false here. Current chain-state verification is a separate step.
    pub current_unspent_established: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum FullProofVerificationOutcomeV1 {
    Valid { facts: FullProofVerificationV1 },
    Inconclusive { reason: String },
    Invalid { reason: String },
}

/// Do not conflate an unimplemented script family with an invalid signature.
pub fn verification_outcome(
    request: &FullMessageRequestV1,
    network: bitcoin::Network,
    proof: &str,
) -> FullProofVerificationOutcomeV1 {
    match verify(request, network, proof) {
        Ok(facts) => FullProofVerificationOutcomeV1::Valid { facts },
        Err(Error::UnsupportedScript) => FullProofVerificationOutcomeV1::Inconclusive {
            reason: Error::UnsupportedScript.to_string(),
        },
        Err(error) => FullProofVerificationOutcomeV1::Invalid {
            reason: error.to_string(),
        },
    }
}

/// A bounded observation from the configured chain backend. Funds can change
/// after this interval; this record never claims completeness or reserves them.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FundsChainObservationV1 {
    pub selected_outputs: Vec<DisclosedOutputV1>,
    pub height: u32,
    pub tip_hash: String,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
}

/// Public, secret-free capture. A shell can drop its wallet lock/RefCell borrow
/// before performing backend work. Its fields cannot be supplied by a dapp.
pub struct FundsProofCapture {
    request: FullMessageRequestV1,
    network: bitcoin::Network,
    identity: String,
    generation: u64,
    account_generation: u64,
    selected: Vec<DisclosedOutputV1>,
}

/// Opaque resolved authority; deserialize is intentionally unavailable.
pub struct ResolvedFundsProof {
    capture: FundsProofCapture,
    source: String,
    observation: FundsChainObservationV1,
}
impl ResolvedFundsProof {
    pub fn observation(&self) -> &FundsChainObservationV1 {
        &self.observation
    }
}
impl FundsProofCapture {
    #[doc(hidden)]
    pub fn is_current(&self, wallet: &crate::builder::ZincWallet) -> bool {
        self.network == wallet.network()
            && self.identity == wallet.current_state_identity()
            && self.generation == wallet.dapp_read_generation
            && self.account_generation == wallet.account_generation
    }
    #[cfg(feature = "network")]
    pub async fn resolve(self, esplora_url: &str) -> Result<ResolvedFundsProof, Error> {
        let observation =
            resolve_funds_observation(self.network, self.selected.clone(), esplora_url).await?;
        Ok(ResolvedFundsProof {
            capture: self,
            source: esplora_url.trim_end_matches('/').into(),
            observation,
        })
    }
}

#[cfg(feature = "network")]
async fn resolve_funds_observation(
    network: bitcoin::Network,
    selected_outputs: Vec<DisclosedOutputV1>,
    esplora_url: &str,
) -> Result<FundsChainObservationV1, Error> {
    use crate::builder::{configured_esplora_client, wasm_now_secs};
    let started_at_unix = wasm_now_secs();
    let client = configured_esplora_client(esplora_url).map_err(|_| Error::BackendUnavailable)?;
    let genesis = client
        .get_block_hash(0)
        .await
        .map_err(|_| Error::BackendUnavailable)?;
    if genesis != bitcoin::blockdata::constants::genesis_block(network).block_hash() {
        return Err(Error::FundsSpentOrStale);
    }
    let height = client
        .get_height()
        .await
        .map_err(|_| Error::BackendUnavailable)?;
    let tip = client
        .get_block_hash(height)
        .await
        .map_err(|_| Error::BackendUnavailable)?;
    for selected in &selected_outputs {
        let outpoint =
            OutPoint::from_str(&selected.outpoint).map_err(|_| Error::InvalidSelection)?;
        let tx = client
            .get_tx(&outpoint.txid)
            .await
            .map_err(|_| Error::BackendUnavailable)?
            .ok_or(Error::FundsSpentOrStale)?;
        let expected_script = Address::from_str(&selected.address)
            .map_err(|_| Error::InvalidSelection)?
            .require_network(network)
            .map_err(|_| Error::InvalidSelection)?
            .script_pubkey();
        if tx.compute_txid() != outpoint.txid
            || tx.output.get(outpoint.vout as usize)
                != Some(&TxOut {
                    value: Amount::from_sat(selected.value_sats),
                    script_pubkey: expected_script,
                })
        {
            return Err(Error::FundsSpentOrStale);
        }
        let status = client
            .get_tx_status(&outpoint.txid)
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        if !status.confirmed
            || status.block_height.is_none_or(|h| h > height)
            || status.block_hash.is_none()
        {
            return Err(Error::FundsSpentOrStale);
        }
        let confirmed_hash = client
            .get_block_hash(status.block_height.ok_or(Error::FundsSpentOrStale)?)
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        if Some(confirmed_hash) != status.block_hash
            || client
                .get_output_status(&outpoint.txid, u64::from(outpoint.vout))
                .await
                .map_err(|_| Error::BackendUnavailable)?
                .is_none_or(|s| s.spent)
        {
            return Err(Error::FundsSpentOrStale);
        }
    }
    if client
        .get_height()
        .await
        .map_err(|_| Error::BackendUnavailable)?
        != height
        || client
            .get_block_hash(height)
            .await
            .map_err(|_| Error::BackendUnavailable)?
            != tip
    {
        return Err(Error::FundsSpentOrStale);
    }
    let finished_at_unix = wasm_now_secs();
    if finished_at_unix < started_at_unix || finished_at_unix - started_at_unix > 30 {
        return Err(Error::FundsSpentOrStale);
    }
    Ok(FundsChainObservationV1 {
        selected_outputs,
        height,
        tip_hash: tip.to_string(),
        started_at_unix,
        finished_at_unix,
    })
}

impl crate::builder::ZincWallet {
    pub fn capture_message_funds(
        &self,
        request: &FullMessageRequestV1,
    ) -> Result<FundsProofCapture, Error> {
        let selected = self.message_funds_selection(request)?;
        Ok(FundsProofCapture {
            request: request.clone(),
            network: self.network(),
            identity: self.current_state_identity(),
            generation: self.dapp_read_generation,
            account_generation: self.account_generation,
            selected,
        })
    }

    #[cfg(feature = "network")]
    pub async fn observe_message_funds(
        &self,
        request: &FullMessageRequestV1,
        esplora_url: &str,
    ) -> Result<FundsChainObservationV1, Error> {
        Ok(self
            .capture_message_funds(request)?
            .resolve(esplora_url)
            .await?
            .observation)
    }

    /// Consume freshly resolved authority at the final key-access boundary.
    /// Shell origin/grant/epoch and exact user-consent checks are also required.
    pub fn sign_message_funds_observed(
        &self,
        request: &FullMessageRequestV1,
        resolved: ResolvedFundsProof,
        esplora_url: &str,
    ) -> Result<String, Error> {
        self.validate_message_funds_observed(request, &resolved, esplora_url)?;
        self.sign_message_funds_offline(request)
    }

    pub fn validate_message_funds_observed(
        &self,
        request: &FullMessageRequestV1,
        resolved: &ResolvedFundsProof,
        esplora_url: &str,
    ) -> Result<(), Error> {
        let now = crate::builder::wasm_now_secs();
        let capture = &resolved.capture;
        if capture.request != *request
            || !capture.is_current(self)
            || resolved.source != esplora_url.trim_end_matches('/')
            || capture.selected != self.message_funds_selection(request)?
            || resolved.observation.selected_outputs != capture.selected
            || now < resolved.observation.finished_at_unix
            || now
                .checked_sub(resolved.observation.started_at_unix)
                .is_none_or(|age| age > 30)
        {
            return Err(Error::FundsSpentOrStale);
        }
        Ok(())
    }

    /// Convenience for callers already owning an immutable wallet. Shells with
    /// mutable state should capture, release their guard, resolve, then recheck
    /// their authorization epoch and consume the resolved proof under a fresh guard.
    #[cfg(feature = "network")]
    pub async fn sign_message_funds(
        &self,
        request: &FullMessageRequestV1,
        esplora_url: &str,
    ) -> Result<String, Error> {
        let resolved = self
            .capture_message_funds(request)?
            .resolve(esplora_url)
            .await?;
        self.sign_message_funds_observed(request, resolved, esplora_url)
    }
}

pub(crate) struct FundsInput {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub key: SecretKey,
}

impl Drop for FundsInput {
    fn drop(&mut self) {
        self.key.non_secure_erase();
    }
}

fn construct(request: &FullMessageRequestV1, address: &Address) -> (Transaction, Transaction) {
    let (spend, mut sign) = virtual_transactions(address, &request.message);
    sign.version = transaction::Version(request.tx_version);
    sign.lock_time = absolute::LockTime::from_consensus(request.lock_time);
    sign.input[0].sequence = Sequence(request.sequence);
    (spend, sign)
}

fn push(bytes: Vec<u8>) -> Result<PushBytesBuf, Error> {
    PushBytesBuf::try_from(bytes).map_err(|_| Error::InvalidProof)
}

/// Only standard, exact single-key scripts are enabled. P2SH means the checked
/// nested P2WPKH redeem script, never arbitrary P2SH execution.
fn satisfy(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    key: &SecretKey,
) -> Result<(ScriptBuf, Witness), Error> {
    let secp = Secp256k1::new();
    let public =
        bitcoin::CompressedPublicKey(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, key));
    let prevout = &prevouts[index];
    let script = &prevout.script_pubkey;
    let mut cache = SighashCache::new(tx);
    if script.is_p2tr() {
        let internal = TemporaryKeypair(Keypair::from_secret_key(&secp, key));
        let (public, _) = internal.0.x_only_public_key();
        if ScriptBuf::new_p2tr(&secp, public, None) != *script {
            return Err(Error::AddressNotOwned);
        }
        let tweaked = TemporaryKeypair(internal.0.tap_tweak(&secp, None).to_keypair());
        let hash = cache
            .taproot_key_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                TapSighashType::Default,
            )
            .map_err(|_| Error::InvalidProof)?;
        let sig =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &tweaked.0);
        return Ok((ScriptBuf::new(), Witness::from_slice(&[sig.as_ref()])));
    }
    let redeem = ScriptBuf::new_p2wpkh(&public.wpubkey_hash());
    let hash = if script.is_p2pkh() {
        if ScriptBuf::new_p2pkh(&public.pubkey_hash()) != *script {
            return Err(Error::AddressNotOwned);
        }
        cache
            .legacy_signature_hash(index, script, EcdsaSighashType::All.to_u32())
            .map(Hash::to_byte_array)
            .map_err(|_| Error::InvalidProof)?
    } else {
        if *script != redeem && *script != redeem.to_p2sh() {
            return Err(Error::AddressNotOwned);
        }
        cache
            .p2wpkh_signature_hash(index, &redeem, prevout.value, EcdsaSighashType::All)
            .map(Hash::to_byte_array)
            .map_err(|_| Error::InvalidProof)?
    };
    let signature =
        bitcoin::ecdsa::Signature::sighash_all(secp.sign_ecdsa(&Message::from_digest(hash), key));
    if script.is_p2pkh() {
        Ok((
            Builder::new()
                .push_slice(push(signature.to_vec())?)
                .push_slice(public.to_bytes())
                .into_script(),
            Witness::new(),
        ))
    } else {
        let script_sig = if script.is_p2sh() {
            Builder::new()
                .push_slice(push(redeem.into_bytes())?)
                .into_script()
        } else {
            ScriptBuf::new()
        };
        Ok((
            script_sig,
            Witness::from_slice(&[signature.to_vec(), public.to_bytes().to_vec()]),
        ))
    }
}

pub(crate) fn sign(
    request: &FullMessageRequestV1,
    network: bitcoin::Network,
    key: SecretKey,
    funds: Vec<FundsInput>,
) -> Result<String, Error> {
    let key = TemporarySecret(key);
    let address = request.validate(network)?;
    let (spend, mut tx) = construct(request, &address);
    let expected = request.selected_outpoints.as_deref().unwrap_or_default();
    if expected.len() != funds.len() {
        return Err(Error::InvalidSelection);
    }
    let mut prevouts = spend.output.clone();
    for (input, selected) in funds.iter().zip(expected) {
        if input.outpoint.to_string() != *selected
            || (!input.txout.script_pubkey.is_p2wpkh() && !input.txout.script_pubkey.is_p2tr())
            || input.txout.value == Amount::ZERO
            || input.txout.value > Amount::MAX_MONEY
        {
            return Err(Error::InvalidSelection);
        }
        tx.input.push(TxIn {
            previous_output: input.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        });
        prevouts.push(input.txout.clone());
    }
    // ALL/DEFAULT signatures commit to every selected outpoint and the virtual
    // first input. Removing that input to create an ordinary spend invalidates them.
    for (i, secret) in std::iter::once(&key.0)
        .chain(funds.iter().map(|input| &input.key))
        .enumerate()
    {
        let (script_sig, witness) = satisfy(&tx, i, &prevouts, secret)?;
        tx.input[i].script_sig = script_sig;
        tx.input[i].witness = witness;
    }
    let proof = match request.scheme {
        FullProofScheme::Bip322Full => format!("ful{}", STANDARD.encode(consensus::serialize(&tx))),
        FullProofScheme::ProofOfFunds => {
            let mut unsigned = tx.clone();
            for i in &mut unsigned.input {
                i.script_sig = ScriptBuf::new();
                i.witness = Witness::new();
            }
            let mut psbt = Psbt::from_unsigned_tx(unsigned).map_err(|_| Error::InvalidProof)?;
            for (i, input) in psbt.inputs.iter_mut().enumerate() {
                if i == 0 && address.script_pubkey().is_p2pkh() {
                    input.non_witness_utxo = Some(spend.clone());
                } else {
                    input.witness_utxo = Some(prevouts[i].clone());
                }
                if !tx.input[i].script_sig.is_empty() {
                    input.final_script_sig = Some(tx.input[i].script_sig.clone());
                }
                if !tx.input[i].witness.is_empty() {
                    input.final_script_witness = Some(tx.input[i].witness.clone());
                }
            }
            format!("pof{}", STANDARD.encode(psbt.serialize()))
        }
    };
    verify(request, network, &proof)?;
    Ok(proof)
}

fn decode(proof: &str, prefix: &str) -> Result<Vec<u8>, Error> {
    if proof.len() > MAX_ENCODED_PROOF {
        return Err(Error::InvalidProof);
    }
    let raw = proof.strip_prefix(prefix).ok_or(Error::InvalidProof)?;
    let bytes = STANDARD.decode(raw).map_err(|_| Error::InvalidProof)?;
    if STANDARD.encode(&bytes) != raw {
        return Err(Error::InvalidProof);
    }
    Ok(bytes)
}

/// Bound counts before Bitcoin's general-purpose decoders allocate. These limits
/// belong to this small proof domain, not to the consensus transaction format.
struct BoundedBytes<'a>(&'a [u8]);
impl<'a> BoundedBytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::InvalidProof);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn count(&mut self, limit: usize) -> Result<usize, Error> {
        let first = self.take(1)?[0];
        let value = match first {
            253 => {
                let n =
                    u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| Error::InvalidProof)?);
                if n < 253 {
                    return Err(Error::InvalidProof);
                }
                u64::from(n)
            }
            254 => {
                let n =
                    u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| Error::InvalidProof)?);
                if n <= 0xffff {
                    return Err(Error::InvalidProof);
                }
                u64::from(n)
            }
            255 => {
                let n =
                    u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| Error::InvalidProof)?);
                if n <= 0xffff_ffff {
                    return Err(Error::InvalidProof);
                }
                n
            }
            n => u64::from(n),
        };
        let n = usize::try_from(value).map_err(|_| Error::InvalidProof)?;
        if n > limit {
            return Err(Error::InvalidProof);
        }
        Ok(n)
    }
    fn sized(&mut self, limit: usize) -> Result<&'a [u8], Error> {
        let n = self.count(limit)?;
        self.take(n)
    }
}
fn bound_transaction(bytes: &[u8]) -> Result<usize, Error> {
    let mut r = BoundedBytes(bytes);
    r.take(4)?;
    let segwit = r.0.first() == Some(&0);
    if segwit && r.take(2)? != [0, 1] {
        return Err(Error::InvalidProof);
    }
    let inputs = r.count(MAX_SELECTED_OUTPUTS + 1)?;
    if inputs == 0 {
        return Err(Error::InvalidProof);
    }
    for _ in 0..inputs {
        r.take(36)?;
        r.sized(2048)?;
        r.take(4)?;
    }
    if r.count(1)? != 1 {
        return Err(Error::InvalidProof);
    }
    r.take(8)?;
    r.sized(2048)?;
    if segwit {
        for _ in 0..inputs {
            let n = r.count(16)?;
            for _ in 0..n {
                r.sized(2048)?;
            }
        }
    }
    r.take(4)?;
    if !r.0.is_empty() {
        return Err(Error::InvalidProof);
    }
    Ok(inputs)
}
fn bound_psbt(bytes: &[u8]) -> Result<(), Error> {
    let mut r = BoundedBytes(bytes);
    if r.take(5)? != b"psbt\xff" {
        return Err(Error::InvalidProof);
    }
    let mut inputs = None;
    let mut global_ended = false;
    for _ in 0..32 {
        let key = r.sized(128)?;
        if key.is_empty() {
            global_ended = true;
            break;
        }
        let value = r.sized(16_384)?;
        if key == [0] {
            if inputs.is_some() {
                return Err(Error::InvalidProof);
            }
            inputs = Some(bound_transaction(value)?);
        }
    }
    if !global_ended {
        return Err(Error::InvalidProof);
    }
    let inputs = inputs.ok_or(Error::InvalidProof)?;
    for _ in 0..=inputs {
        let mut ended = false;
        for _ in 0..32 {
            let key = r.sized(128)?;
            if key.is_empty() {
                ended = true;
                break;
            }
            r.sized(16_384)?;
        }
        if !ended {
            return Err(Error::InvalidProof);
        }
    }
    if !r.0.is_empty() {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

fn pushes(script: &bitcoin::Script) -> Result<Vec<Vec<u8>>, Error> {
    script
        .instructions_minimal()
        .map(|i| match i {
            Ok(Instruction::PushBytes(b)) => Ok(b.as_bytes().to_vec()),
            _ => Err(Error::InvalidProof),
        })
        .collect()
}

fn verify_input(tx: &Transaction, index: usize, prevouts: &[TxOut]) -> Result<(), Error> {
    let input = &tx.input[index];
    let prevout = &prevouts[index];
    let script = &prevout.script_pubkey;
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(tx);
    if script.is_p2tr() {
        if !input.script_sig.is_empty() || input.witness.is_empty() {
            return Err(Error::InvalidProof);
        }
        if input.witness.len() != 1 {
            return Err(Error::UnsupportedScript);
        }
        let bytes = input.witness.iter().next().ok_or(Error::InvalidProof)?;
        if bytes.len() == 65 && bytes[64] == 0 {
            return Err(Error::InvalidProof);
        }
        let sig =
            bitcoin::taproot::Signature::from_slice(bytes).map_err(|_| Error::InvalidProof)?;
        if ![TapSighashType::Default, TapSighashType::All].contains(&sig.sighash_type) {
            return Err(Error::InvalidProof);
        }
        let public = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
            .map_err(|_| Error::InvalidProof)?;
        let hash = cache
            .taproot_key_spend_signature_hash(index, &Prevouts::All(prevouts), sig.sighash_type)
            .map_err(|_| Error::InvalidProof)?;
        return secp
            .verify_schnorr(
                &sig.signature,
                &Message::from_digest(hash.to_byte_array()),
                &public,
            )
            .map_err(|_| Error::InvalidProof);
    }
    if script.is_p2sh() {
        let redeem = pushes(&input.script_sig)?;
        if redeem
            .last()
            .is_none_or(|bytes| !bitcoin::Script::from_bytes(bytes).is_p2wpkh())
        {
            return Err(Error::UnsupportedScript);
        }
    }
    let stack = if script.is_p2pkh() {
        if !input.witness.is_empty() {
            return Err(Error::InvalidProof);
        }
        pushes(&input.script_sig)?
    } else {
        input.witness.to_vec()
    };
    if stack.len() != 2 || stack[1].len() != 33 {
        return Err(Error::InvalidProof);
    }
    let public =
        bitcoin::CompressedPublicKey::from_slice(&stack[1]).map_err(|_| Error::InvalidProof)?;
    let sig = bitcoin::ecdsa::Signature::from_slice(&stack[0]).map_err(|_| Error::InvalidProof)?;
    let mut low_s = sig.signature;
    low_s.normalize_s();
    if sig.sighash_type != EcdsaSighashType::All || low_s != sig.signature {
        return Err(Error::InvalidProof);
    }
    let hash = if script.is_p2pkh() {
        if ScriptBuf::new_p2pkh(&public.pubkey_hash()) != *script {
            return Err(Error::InvalidProof);
        }
        cache
            .legacy_signature_hash(index, script, EcdsaSighashType::All.to_u32())
            .map(Hash::to_byte_array)
            .map_err(|_| Error::InvalidProof)?
    } else {
        let redeem = ScriptBuf::new_p2wpkh(&public.wpubkey_hash());
        if script.is_p2sh() {
            if pushes(&input.script_sig)? != [redeem.to_bytes()] || redeem.to_p2sh() != *script {
                return Err(Error::InvalidProof);
            }
        } else if *script != redeem || !input.script_sig.is_empty() {
            return Err(Error::InvalidProof);
        }
        cache
            .p2wpkh_signature_hash(index, &redeem, prevout.value, EcdsaSighashType::All)
            .map(Hash::to_byte_array)
            .map_err(|_| Error::InvalidProof)?
    };
    secp.verify_ecdsa(&Message::from_digest(hash), &sig.signature, &public.0)
        .map_err(|_| Error::InvalidProof)
}

/// Verify exact supported script families. An unsupported script is an explicit
/// unsupported result, never a claim that every possible Bitcoin script is invalid.
pub fn verify(
    request: &FullMessageRequestV1,
    network: bitcoin::Network,
    proof: &str,
) -> Result<FullProofVerificationV1, Error> {
    let address = request.validate(network)?;
    let (spend, expected_tx) = construct(request, &address);
    let mut prevouts = spend.output.clone();
    let tx = match request.scheme {
        FullProofScheme::Bip322Full => {
            let bytes = decode(proof, "ful")?;
            bound_transaction(&bytes)?;
            consensus::deserialize::<Transaction>(&bytes).map_err(|_| Error::InvalidProof)?
        }
        FullProofScheme::ProofOfFunds => {
            let bytes = decode(proof, "pof")?;
            bound_psbt(&bytes)?;
            let psbt = Psbt::deserialize(&bytes).map_err(|_| Error::InvalidProof)?;
            let selected = request
                .selected_outpoints
                .as_ref()
                .ok_or(Error::InvalidSelection)?;
            if psbt.version != 0
                || psbt.inputs.len() != selected.len() + 1
                || !psbt.xpub.is_empty()
                || !psbt.proprietary.is_empty()
                || !psbt.unknown.is_empty()
            {
                return Err(Error::InvalidProof);
            }
            let mut tx = psbt.unsigned_tx;
            for (i, input) in psbt.inputs.into_iter().enumerate() {
                // Finalized proofs disclose only required UTXOs and final stacks;
                // derivation paths, partial signatures and extra records are refused.
                let mut allowed = bitcoin::psbt::Input::default();
                allowed.witness_utxo.clone_from(&input.witness_utxo);
                allowed.non_witness_utxo.clone_from(&input.non_witness_utxo);
                allowed.final_script_sig.clone_from(&input.final_script_sig);
                allowed
                    .final_script_witness
                    .clone_from(&input.final_script_witness);
                if input != allowed {
                    return Err(Error::InvalidProof);
                }
                if i == 0 {
                    if address.script_pubkey().is_p2pkh() {
                        if input.non_witness_utxo != Some(spend.clone())
                            || input.witness_utxo.is_some()
                        {
                            return Err(Error::InvalidProof);
                        }
                    } else if input.witness_utxo != Some(spend.output[0].clone())
                        || input.non_witness_utxo.is_some()
                    {
                        return Err(Error::InvalidProof);
                    }
                } else {
                    if tx.input[i].previous_output.to_string() != selected[i - 1]
                        || input.non_witness_utxo.is_some()
                    {
                        return Err(Error::InvalidSelection);
                    }
                    let prevout = input.witness_utxo.ok_or(Error::InvalidProof)?;
                    if (!prevout.script_pubkey.is_p2wpkh() && !prevout.script_pubkey.is_p2tr())
                        || prevout.value == Amount::ZERO
                        || prevout.value > Amount::MAX_MONEY
                    {
                        return Err(Error::UnsupportedScript);
                    }
                    prevouts.push(prevout);
                }
                tx.input[i].script_sig = input.final_script_sig.unwrap_or_default();
                tx.input[i].witness = input.final_script_witness.unwrap_or_default();
            }
            if psbt
                .outputs
                .iter()
                .any(|o| *o != bitcoin::psbt::Output::default())
            {
                return Err(Error::InvalidProof);
            }
            tx
        }
    };
    if tx.input.len() != prevouts.len()
        || tx.version != expected_tx.version
        || tx.lock_time != expected_tx.lock_time
        || tx.output != expected_tx.output
        || tx.input.first().is_none_or(|i| {
            i.previous_output != expected_tx.input[0].previous_output
                || i.sequence != expected_tx.input[0].sequence
        })
        || tx
            .input
            .iter()
            .skip(1)
            .any(|i| i.sequence != Sequence::ZERO)
    {
        return Err(Error::InvalidProof);
    }
    let mut selected_outputs = Vec::new();
    let mut sum = Amount::ZERO;
    for (i, prevout) in prevouts.iter().enumerate() {
        sum = sum.checked_add(prevout.value).ok_or(Error::InvalidProof)?;
        if sum > Amount::MAX_MONEY {
            return Err(Error::InvalidProof);
        }
        verify_input(&tx, i, &prevouts)?;
        if i > 0 {
            selected_outputs.push(DisclosedOutputV1 {
                outpoint: tx.input[i].previous_output.to_string(),
                address: Address::from_script(&prevout.script_pubkey, network)
                    .map_err(|_| Error::UnsupportedScript)?
                    .to_string(),
                value_sats: prevout.value.to_sat(),
            });
        }
    }
    Ok(FullProofVerificationV1 {
        lock_time: tx.lock_time.to_consensus_u32(),
        sequence: tx.input[0].sequence.to_consensus_u32(),
        selected_outputs,
        current_unspent_established: false,
    })
}

#[cfg(test)]
mod tests;
