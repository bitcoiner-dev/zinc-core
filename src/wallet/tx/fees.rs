//! Fee-rate conversion helpers and safety ceilings.

use crate::error::ZincError;
use bitcoin::{Amount, FeeRate};

/// Convert a possibly-fractional sat/vB fee rate into a [`FeeRate`] without
/// losing sub-sat precision (1 sat/vB = 250 sat/kwu). Rounds up at kwu
/// granularity, so the effective rate never falls below the requested one.
pub fn fee_rate_from_sat_per_vb_f64(rate_sat_vb: f64) -> Result<FeeRate, ZincError> {
    if !rate_sat_vb.is_finite() || rate_sat_vb <= 0.0 || rate_sat_vb > 100_000.0 {
        return Err(ZincError::ConfigError(format!(
            "Invalid fee rate: {rate_sat_vb} sat/vB"
        )));
    }
    // The range check above proves this conversion is positive and bounded by
    // 25,000,000, well inside the exact integer range of both f64 and u64.
    #[allow(clippy::cast_sign_loss)]
    let sats_per_kwu = (rate_sat_vb * 250.0).ceil() as u64;
    Ok(FeeRate::from_sat_per_kwu(sats_per_kwu))
}

/// Fee in sats for a transaction of `vsize` vbytes at `rate`, rounding up at
/// kwu precision instead of re-rounding the rate to whole sat/vB.
#[must_use]
pub fn fee_for_vsize(rate: FeeRate, vsize: u64) -> u64 {
    rate.fee_vb(vsize).map_or(u64::MAX, Amount::to_sat)
}

/// Absolute component of the fail-closed absurd-fee ceiling.
pub const ABSURD_FEE_SATS: u64 = 1_000_000;
/// Rate component of the fail-closed absurd-fee ceiling.
pub const ABSURD_FEE_RATE_SAT_VB: u64 = 5_000;
/// Absolute ceiling used only when a signed size cannot be estimated.
pub const ABSURD_UNESTIMATED_FEE_SATS: u64 = 10_000_000;
/// Maximum age of the chain and Ordinals observations used for Companion review.
pub const MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS: u64 = 120;
