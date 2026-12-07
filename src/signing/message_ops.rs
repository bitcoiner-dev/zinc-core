//! Message-only signing (BIP-322 simple/full, proof-of-funds, legacy ECDSA) and key derivation wrappers.

use crate::error::ZincError;
use crate::wallet::{AddressScheme, ZincWallet, DAPP_SIGN_ADDRESS_SEARCH_DEPTH};
use bdk_wallet::KeychainKind;
use bitcoin::{Address, Amount};
use std::str::FromStr;

impl ZincWallet {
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

    pub(super) fn derive_private_key(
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
        self.signer
            .derive_private_key(self.vault_wallet.network(), purpose, account, chain, index)
    }
}
