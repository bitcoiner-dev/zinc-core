//! Bounded BIP-322 simple proofs. This module constructs its own virtual
//! transactions; it never accepts a caller-supplied transaction or spend bypass.
//! Standard simple proofs cover native P2WPKH and BIP86 key-path P2TR.
//! The explicitly named P2SH-P2WPKH compatibility domain uses the historical
//! witness-only encoding with a uniquely reconstructed, address-bound redeem script.
//! It is not the finalized BIP-322 simple format or a fallback from that format.

use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{
    absolute, consensus,
    hashes::{sha256, Hash, HashEngine},
    key::TapTweak,
    opcodes::all::OP_RETURN,
    script::Builder,
    secp256k1::{self, Keypair, Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    transaction, Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_PROOF_BYTES: usize = 200;

pub mod full;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MessageSigningError {
    #[error("message.invalid_request")]
    InvalidRequest,
    #[error("message.unsupported_script")]
    UnsupportedScript,
    #[error("message.address_not_owned")]
    AddressNotOwned,
    #[error("message.invalid_proof")]
    InvalidProof,
    #[error("message.capability_missing")]
    CapabilityMissing,
    #[error("message.invalid_selection")]
    InvalidSelection,
    #[error("message.backend_unavailable")]
    BackendUnavailable,
    #[error("message.funds_spent_or_stale")]
    FundsSpentOrStale,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SimpleProofFormat {
    Prefixed,
    BareBase64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum SimpleProofScheme {
    #[serde(rename = "bip322-simple")]
    Bip322Simple,
    /// Historical witness-only Nested `SegWit` transport. Never emitted with an
    /// `smp` prefix or selected as an error-driven fallback from another scheme.
    #[serde(rename = "bip322-p2sh-p2wpkh")]
    Bip322P2shP2wpkh,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum MessageEncoding {
    #[serde(rename = "utf8")]
    Utf8,
}

/// Exact, versioned transport shared by native and WASM. UTF-8 bytes are never
/// trimmed or normalized, including empty messages and Unicode controls.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SimpleMessageRequestV1 {
    pub version: u8,
    pub scheme: SimpleProofScheme,
    pub address: String,
    pub message: String,
    pub encoding: MessageEncoding,
    pub format: SimpleProofFormat,
}

/// Explicit domains only. The schemes remain distinct and no transaction
/// supplied by a caller can enter this request type.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Bip322MessageRequestV1 {
    Simple(SimpleMessageRequestV1),
    Full(full::FullMessageRequestV1),
}

impl SimpleMessageRequestV1 {
    pub fn validate(&self, network: Network) -> Result<Address, MessageSigningError> {
        if self.version != 1 || self.message.len() > MAX_MESSAGE_BYTES || self.address.len() > 160 {
            return Err(MessageSigningError::InvalidRequest);
        }
        let address = Address::from_str(&self.address)
            .map_err(|_| MessageSigningError::InvalidRequest)?
            .require_network(network)
            .map_err(|_| MessageSigningError::InvalidRequest)?;
        let script = address.script_pubkey();
        match self.scheme {
            SimpleProofScheme::Bip322Simple => {
                if !script.is_p2wpkh() && !script.is_p2tr() {
                    return Err(MessageSigningError::UnsupportedScript);
                }
            }
            SimpleProofScheme::Bip322P2shP2wpkh => {
                if self.format != SimpleProofFormat::BareBase64 {
                    return Err(MessageSigningError::InvalidRequest);
                }
                if !script.is_p2sh() {
                    return Err(MessageSigningError::UnsupportedScript);
                }
            }
        }
        Ok(address)
    }
}

pub fn message_hash(message: &str) -> sha256::Hash {
    let tag = sha256::Hash::hash(b"BIP0322-signed-message");
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(message.as_bytes());
    sha256::Hash::from_engine(engine)
}

fn virtual_transactions(address: &Address, message: &str) -> (Transaction, Transaction) {
    let to_spend = Transaction {
        version: transaction::Version(0),
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new()
                .push_int(0)
                .push_slice(message_hash(message).to_byte_array())
                .into_script(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: address.script_pubkey(),
        }],
    };
    let to_sign = Transaction {
        version: transaction::Version(0),
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(to_spend.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: Builder::new().push_opcode(OP_RETURN).into_script(),
        }],
    };
    (to_spend, to_sign)
}

struct TemporarySecret(SecretKey);
impl Drop for TemporarySecret {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
struct TemporaryKeypair(Keypair);
impl Drop for TemporaryKeypair {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// Called only after the wallet resolves the active owned address. Secret copies
/// are Rust-owned and erased on drop to the extent supported by secp256k1.
pub(crate) fn sign_simple(
    request: &SimpleMessageRequestV1,
    address: &Address,
    network: Network,
    key: SecretKey,
) -> Result<String, MessageSigningError> {
    let key = TemporarySecret(key);
    if request.validate(network)? != *address {
        return Err(MessageSigningError::InvalidRequest);
    }
    let secp = Secp256k1::new();
    let (spend, sign) = virtual_transactions(address, &request.message);
    let mut cache = SighashCache::new(&sign);
    let script = address.script_pubkey();
    let witness = if script.is_p2wpkh() || script.is_p2sh() {
        let public =
            bitcoin::CompressedPublicKey(secp256k1::PublicKey::from_secret_key(&secp, &key.0));
        let redeem = ScriptBuf::new_p2wpkh(&public.wpubkey_hash());
        let expected = if script.is_p2sh() {
            redeem.to_p2sh()
        } else {
            redeem.clone()
        };
        if expected != script {
            return Err(MessageSigningError::AddressNotOwned);
        }
        let hash = cache
            .p2wpkh_signature_hash(0, &redeem, Amount::ZERO, EcdsaSighashType::All)
            .map_err(|_| MessageSigningError::InvalidRequest)?;
        let signature = bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &key.0),
        );
        Witness::from_slice(&[signature.to_vec(), public.to_bytes().to_vec()])
    } else if script.is_p2tr() {
        let internal = TemporaryKeypair(Keypair::from_secret_key(&secp, &key.0));
        let (public, _) = internal.0.x_only_public_key();
        if ScriptBuf::new_p2tr(&secp, public, None) != script {
            return Err(MessageSigningError::AddressNotOwned);
        }
        let tweaked = TemporaryKeypair(internal.0.tap_tweak(&secp, None).to_keypair());
        let hash = cache
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&spend.output),
                TapSighashType::Default,
            )
            .map_err(|_| MessageSigningError::InvalidRequest)?;
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &tweaked.0);
        Witness::from_slice(&[signature.as_ref()])
    } else {
        return Err(MessageSigningError::UnsupportedScript);
    };
    let encoded = STANDARD.encode(consensus::serialize(&witness));
    let proof = match request.format {
        SimpleProofFormat::Prefixed => format!("smp{encoded}"),
        SimpleProofFormat::BareBase64 => encoded,
    };
    verify_simple(request, network, &proof)?;
    Ok(proof)
}

/// Verify only the qualified simple script families. Unsupported scripts return
/// an explicit error rather than an assertion that arbitrary Script is invalid.
pub fn verify_simple(
    request: &SimpleMessageRequestV1,
    network: Network,
    proof: &str,
) -> Result<(), MessageSigningError> {
    let address = request.validate(network)?;
    if proof.len() > MAX_PROOF_BYTES * 2 {
        return Err(MessageSigningError::InvalidProof);
    }
    let encoded = match request.format {
        SimpleProofFormat::Prefixed => proof
            .strip_prefix("smp")
            .ok_or(MessageSigningError::InvalidProof)?,
        SimpleProofFormat::BareBase64 => proof,
    };
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| MessageSigningError::InvalidProof)?;
    if bytes.len() > MAX_PROOF_BYTES || STANDARD.encode(&bytes) != encoded {
        return Err(MessageSigningError::InvalidProof);
    }
    // These qualified witnesses have one or two short elements. Check their
    // lengths before the generic consensus decoder can allocate from hostile
    // CompactSize counts/lengths (its general Bitcoin limits are much larger).
    let count = if address.script_pubkey().is_p2wpkh() || address.script_pubkey().is_p2sh() {
        2
    } else {
        1
    };
    if bytes.first().copied() != Some(count) {
        return Err(MessageSigningError::InvalidProof);
    }
    let mut cursor = 1;
    for _ in 0..count {
        let length = usize::from(*bytes.get(cursor).ok_or(MessageSigningError::InvalidProof)?);
        if length >= 253 || length > bytes.len().saturating_sub(cursor + 1) {
            return Err(MessageSigningError::InvalidProof);
        }
        cursor += 1 + length;
    }
    if cursor != bytes.len() {
        return Err(MessageSigningError::InvalidProof);
    }
    let witness: Witness =
        consensus::deserialize(&bytes).map_err(|_| MessageSigningError::InvalidProof)?;
    let stack: Vec<&[u8]> = witness.iter().collect();
    let (spend, sign) = virtual_transactions(&address, &request.message);
    let script = address.script_pubkey();
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(&sign);
    if (script.is_p2wpkh() || script.is_p2sh()) && stack.len() == 2 && stack[1].len() == 33 {
        let public = bitcoin::CompressedPublicKey::from_slice(stack[1])
            .map_err(|_| MessageSigningError::InvalidProof)?;
        // Reconstruct only OP_0 PUSH20 HASH160(compressed_pubkey). The address
        // must commit to exactly this redeem script; arbitrary P2SH is excluded.
        let redeem = ScriptBuf::new_p2wpkh(&public.wpubkey_hash());
        let expected = if script.is_p2sh() {
            redeem.to_p2sh()
        } else {
            redeem.clone()
        };
        if expected != script {
            return Err(MessageSigningError::InvalidProof);
        }
        let signature = bitcoin::ecdsa::Signature::from_slice(stack[0])
            .map_err(|_| MessageSigningError::InvalidProof)?;
        let mut low_s = signature.signature;
        low_s.normalize_s();
        if signature.sighash_type != EcdsaSighashType::All || low_s != signature.signature {
            return Err(MessageSigningError::InvalidProof);
        }
        let hash = cache
            .p2wpkh_signature_hash(0, &redeem, Amount::ZERO, EcdsaSighashType::All)
            .map_err(|_| MessageSigningError::InvalidProof)?;
        secp.verify_ecdsa(
            &Message::from_digest(hash.to_byte_array()),
            &signature.signature,
            &public.0,
        )
        .map_err(|_| MessageSigningError::InvalidProof)
    } else if script.is_p2tr() && stack.len() == 1 {
        // An explicit zero byte is not a valid encoding of SIGHASH_DEFAULT.
        if stack[0].len() == 65 && stack[0][64] == 0 {
            return Err(MessageSigningError::InvalidProof);
        }
        let signature = bitcoin::taproot::Signature::from_slice(stack[0])
            .map_err(|_| MessageSigningError::InvalidProof)?;
        if signature.sighash_type != TapSighashType::Default
            && signature.sighash_type != TapSighashType::All
        {
            return Err(MessageSigningError::InvalidProof);
        }
        let public = secp256k1::XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
            .map_err(|_| MessageSigningError::InvalidProof)?;
        let hash = cache
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&spend.output),
                signature.sighash_type,
            )
            .map_err(|_| MessageSigningError::InvalidProof)?;
        secp.verify_schnorr(
            &signature.signature,
            &Message::from_digest(hash.to_byte_array()),
            &public,
        )
        .map_err(|_| MessageSigningError::InvalidProof)
    } else {
        Err(MessageSigningError::InvalidProof)
    }
}

#[cfg(test)]
mod tests;
