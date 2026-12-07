//! Unsigned ord-compatible buyer-offer PSBT construction.
//!
//! Builds a buyer-funded PSBT containing one unsigned seller input (the
//! inscription outpoint) and buyer funding inputs, preserving ord's output
//! ordering (buyer postage at index 0, seller payout at index 1, change
//! afterwards) without signing any inputs so the caller can review first.

use crate::error::ZincError;
use crate::wallet::{AddressScheme, ZincWallet};
use base64::Engine;
use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::psbt::Input as PsbtInput;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, OutPoint, TxOut, Weight};
use bdk_wallet::{KeychainKind, TxOrdering};
use serde::{Deserialize, Serialize};

const DEFAULT_FOREIGN_INPUT_SATISFACTION_WEIGHT_WU: u64 = 272;

/// Input parameters for building an unsigned ord-compatible buyer offer PSBT.
#[derive(Debug, Clone)]
pub struct BuyerOfferPsbtRequest {
    /// Target inscription id for the offer.
    pub inscription_id: String,
    /// Seller outpoint containing the inscription.
    pub seller_outpoint: OutPoint,
    /// Address currently controlling `seller_outpoint` (used for seller input prevout metadata).
    pub seller_input_address: String,
    /// Seller payout address receiving ask payment + postage.
    pub seller_payout_address: String,
    /// Value (postage) currently held by the inscription output.
    pub seller_output_value_sats: u64,
    /// Ask amount (in sats) offered to the seller.
    pub ask_sats: u64,
    /// Desired fee rate (sat/vB).
    pub fee_rate_sat_vb: u64,
}

/// An unsigned buyer offer: built, with coins chosen, but not signed.
///
/// This is the transaction to show the user. After approval, sign
/// `buyer_input_indices` of `psbt` with `ZincWallet::sign_psbt`; the seller's
/// input is never signed by the buyer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferBuildResultV1 {
    /// Unsigned offer PSBT (base64).
    pub psbt: String,
    /// Index of the seller's input.
    pub seller_input_index: usize,
    /// Indices of the buyer's inputs, in transaction order.
    pub buyer_input_indices: Vec<usize>,
    /// Address paid at output 1.
    pub seller_payout_address: String,
    /// Postage returned to the buyer at output 0, in sats.
    pub postage_sats: u64,
    /// Price paid to the seller on top of postage, in sats.
    pub ask_sats: u64,
}

impl ZincWallet {
    /// Build an ord-compatible buyer offer PSBT without signing anything, so it
    /// can be reviewed and approved before any signature exists.
    pub fn build_buyer_offer_psbt(
        &mut self,
        request: &BuyerOfferPsbtRequest,
    ) -> Result<OfferBuildResultV1, ZincError> {
        build_buyer_offer_psbt(self, request)
    }
}

/// Build an ord-compatible buyer offer PSBT without signing anything.
pub fn build_buyer_offer_psbt(
    wallet: &mut ZincWallet,
    request: &BuyerOfferPsbtRequest,
) -> Result<OfferBuildResultV1, ZincError> {
    validate_request(wallet, request)?;

    let wallet_network = wallet.vault_wallet.network();
    let local_payment_address = wallet
        .peek_payment_address(0)
        .ok_or_else(|| ZincError::WalletError("Payment wallet not initialized".to_string()))?;
    let seller_input_address = request
        .seller_input_address
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|e| ZincError::OfferError(format!("invalid seller input address: {e}")))?
        .require_network(wallet_network)
        .map_err(|e| {
            ZincError::OfferError(format!("seller input address network mismatch: {e}"))
        })?;
    let seller_payout_address = request
        .seller_payout_address
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|e| ZincError::OfferError(format!("invalid seller payout address: {e}")))?
        .require_network(wallet_network)
        .map_err(|e| {
            ZincError::OfferError(format!("seller payout address network mismatch: {e}"))
        })?;
    // This builds a BUYER-funded offer: the local wallet funds and signs the
    // buyer inputs, receives the inscription at output[0], and drains change
    // to itself. Output[1] is the counterparty's payout and must therefore NOT
    // be one of our own addresses — paying ourselves would hand the seller an
    // offer that takes their inscription and gives them nothing.
    if seller_payout_address.script_pubkey() == local_payment_address.script_pubkey() {
        return Err(ZincError::OfferError(
            "seller_payout_address must not be this wallet's own payment address; \
             the payout belongs to the seller"
                .to_string(),
        ));
    }
    if wallet
        .vault_wallet
        .is_mine(seller_payout_address.script_pubkey())
        || wallet
            .payment_wallet
            .as_ref()
            .is_some_and(|w| w.is_mine(seller_payout_address.script_pubkey()))
    {
        return Err(ZincError::OfferError(
            "seller_payout_address belongs to this wallet; the payout belongs to the seller"
                .to_string(),
        ));
    }

    let buyer_receive_address = wallet
        .vault_wallet
        .peek_address(KeychainKind::External, 0)
        .address;
    let seller_payout_sats = request
        .ask_sats
        .checked_add(request.seller_output_value_sats)
        .ok_or_else(|| ZincError::OfferError("ask_sats + postage overflows u64".to_string()))?;

    let fee_rate = FeeRate::from_sat_per_vb(request.fee_rate_sat_vb)
        .ok_or_else(|| ZincError::OfferError("invalid fee rate".to_string()))?;
    let seller_psbt_input = PsbtInput {
        witness_utxo: Some(TxOut {
            value: Amount::from_sat(request.seller_output_value_sats),
            script_pubkey: seller_input_address.script_pubkey(),
        }),
        ..Default::default()
    };

    let unavailable = wallet.unavailable_outpoints();
    let signing_wallet = if wallet.scheme == AddressScheme::Dual {
        wallet
            .payment_wallet
            .as_mut()
            .ok_or_else(|| ZincError::WalletError("Payment wallet not initialized".to_string()))?
    } else {
        &mut wallet.vault_wallet
    };
    let main_change_script = signing_wallet
        .peek_address(KeychainKind::External, 0)
        .script_pubkey();

    let mut builder = signing_wallet.build_tx();
    builder.unspendable(unavailable);

    // Match ord's offer template invariants:
    // - preserve recipient insertion order (buyer postage, then seller payout),
    // - keep manually added seller foreign input ahead of algorithmic buyer inputs.
    builder.ordering(TxOrdering::Untouched);

    builder
        .add_recipient(
            buyer_receive_address.script_pubkey(),
            Amount::from_sat(request.seller_output_value_sats),
        )
        .add_recipient(
            seller_payout_address.script_pubkey(),
            Amount::from_sat(seller_payout_sats),
        )
        .drain_to(main_change_script)
        .fee_rate(fee_rate)
        .only_witness_utxo()
        .add_foreign_utxo(
            request.seller_outpoint,
            seller_psbt_input,
            Weight::from_wu(DEFAULT_FOREIGN_INPUT_SATISFACTION_WEIGHT_WU),
        )
        .map_err(|e| ZincError::OfferError(format!("failed adding seller input: {e}")))?;

    let unsigned_psbt = builder
        .finish()
        .map_err(|e| ZincError::OfferError(format!("failed to build offer psbt: {e}")))?;
    let unsigned_psbt_base64 =
        base64::engine::general_purpose::STANDARD.encode(unsigned_psbt.serialize());

    let seller_input_index = unsigned_psbt
        .unsigned_tx
        .input
        .iter()
        .position(|input| input.previous_output == request.seller_outpoint)
        .ok_or_else(|| {
            ZincError::OfferError(format!(
                "offer psbt is missing seller input {}",
                request.seller_outpoint
            ))
        })?;

    let buyer_input_indices: Vec<usize> = (0..unsigned_psbt.inputs.len())
        .filter(|index| *index != seller_input_index)
        .collect();
    if buyer_input_indices.is_empty() {
        return Err(ZincError::OfferError(
            "offer psbt must include at least one buyer input".to_string(),
        ));
    }

    Ok(OfferBuildResultV1 {
        psbt: unsigned_psbt_base64,
        seller_input_index,
        buyer_input_indices,
        seller_payout_address: seller_payout_address.to_string(),
        postage_sats: request.seller_output_value_sats,
        ask_sats: request.ask_sats,
    })
}

fn validate_request(wallet: &ZincWallet, request: &BuyerOfferPsbtRequest) -> Result<(), ZincError> {
    if !wallet.ordinals_verified {
        return Err(ZincError::WalletError(
            "Ordinals verification failed - safety lock engaged. Please retry sync.".to_string(),
        ));
    }

    if request.inscription_id.trim().is_empty() {
        return Err(ZincError::OfferError(
            "inscription_id must not be empty".to_string(),
        ));
    }
    if request.seller_input_address.trim().is_empty() {
        return Err(ZincError::OfferError(
            "seller_input_address must not be empty".to_string(),
        ));
    }
    if request.seller_payout_address.trim().is_empty() {
        return Err(ZincError::OfferError(
            "seller_payout_address must not be empty".to_string(),
        ));
    }
    if request.ask_sats == 0 {
        return Err(ZincError::OfferError("ask_sats must be > 0".to_string()));
    }
    if request.seller_output_value_sats == 0 {
        return Err(ZincError::OfferError(
            "seller output value must be > 0".to_string(),
        ));
    }

    Ok(())
}
