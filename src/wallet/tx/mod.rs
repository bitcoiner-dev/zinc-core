//! Transaction construction, planning, fee helpers, and intent validation.

pub mod bitcoin;
pub mod buyer_offer;
pub mod coin_control;
pub mod fees;
pub mod intents;
pub mod rune_batch;
pub mod runes;

pub use buyer_offer::{build_buyer_offer_psbt, BuyerOfferPsbtRequest, OfferBuildResultV1};

pub use fees::{
    fee_for_vsize, fee_rate_from_sat_per_vb_f64, ABSURD_FEE_RATE_SAT_VB, ABSURD_FEE_SATS,
    ABSURD_UNESTIMATED_FEE_SATS, MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS,
};
pub use intents::{
    BitcoinTransferIntent, BitcoinTransferResult, CancelIntentDetails, CancelIntentRequest,
    CoinControlAction, CoinControlIntentDetails, CoinControlIntentRequest,
    ConstructedTransactionIntent, ConstructedTransactionIntentRequest, CpfpIntentDetails,
    CpfpIntentRequest, CreatePsbtRequest, CreatePsbtTransportRequest,
    CreateRuneBatchTransferRequest, CreateRuneTransferRequest, ExactTransactionOutput,
    ExactTransactionTemplate, InscriptionTransferIntentDetails, InscriptionTransferIntentRequest,
    RuneBatchTransferIntent, RuneBatchTransferItem, RuneBatchTransferOutput,
    RuneBatchTransferResult, RuneSendableBalance, RuneTransferIntent, RuneTransferResult,
    SmartSendWithSalvageIntentDetails, SmartSendWithSalvageIntentRequest,
};
pub use rune_batch::MAX_STANDARD_RUNESTONE_SCRIPT_BYTES;
