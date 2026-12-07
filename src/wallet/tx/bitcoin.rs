//! Ordinary Bitcoin PSBT creation, Companion PSBT preparation, and offer/listing bridges.

use super::intents::{
    BitcoinTransferIntent, BitcoinTransferResult, ConstructedTransactionIntent, CreatePsbtRequest,
    RuneTransferIntent,
};
use crate::error::ZincError;
use crate::wallet::{AddressScheme, ZincWallet};
use bdk_wallet::KeychainKind;
use bitcoin::psbt::Psbt;
use bitcoin::Sequence;

impl ZincWallet {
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
}
