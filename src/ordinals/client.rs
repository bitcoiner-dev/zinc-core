use super::inscription_cache::CachedInscriptions;
use super::rune_cache::{self, Identities};
use crate::backend_error::{BackendDependencyV1, BackendFailureV1, BackendOperationV1};
use crate::ordinals::error::OrdError;
use crate::ordinals::types::{Inscription, RuneBalance, RuneInfo};
use bitcoin::OutPoint;
use futures_util::{stream, StreamExt, TryStreamExt};
use ordinals::{Epoch, Rarity, Sat};
use reqwest::Client;
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub(crate) const INSCRIPTIONS_BATCH: usize = 100;
const INSCRIPTIONS_RESPONSE_LIMIT: usize = 2 * 1024 * 1024;
const OUTPUTS_BATCH: usize = 100;
const OUTPUTS_MAX_CONCURRENCY: usize = 4;

async fn send_ord_request(
    request: reqwest::RequestBuilder,
    operation: BackendOperationV1,
) -> Result<reqwest::Response, OrdError> {
    crate::backend_pacing::send(request).await.map_err(|error| {
        BackendFailureV1::from_reqwest(&error, BackendDependencyV1::Ord, operation).into()
    })
}

fn ensure_ord_success(
    response: &reqwest::Response,
    operation: BackendOperationV1,
) -> Result<(), OrdError> {
    if response.status().is_success() {
        return Ok(());
    }
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok());
    Err(BackendFailureV1::from_http_status(
        BackendDependencyV1::Ord,
        operation,
        response.status().as_u16(),
        retry_after,
    )
    .into())
}

async fn parse_ord_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    operation: BackendOperationV1,
) -> Result<T, OrdError> {
    let bytes = response
        .bytes()
        .await
        .map_err(|_| OrdError::invalid_response(operation))?;
    from_ord_json_slice(&bytes).map_err(|_| OrdError::invalid_response(operation))
}

/// Deserialize an Ord JSON body without losing integer precision.
///
/// Ord serializes `u128` rune quantities (balances, premine, terms) as bare JSON
/// numbers. Without `arbitrary_precision`, `serde_json` turns any integer beyond
/// the `u64`/`i64` range into an `f64`, so `serde_json::Value` would hold a
/// rounded `1e+23` instead of the exact amount. Every Ord body goes through
/// [`quote_wide_json_integers`] first; amount parsers already accept decimal strings.
fn from_ord_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    serde_json::from_slice(&quote_wide_json_integers(bytes))
}

/// Rewrite every integer literal outside strings that does not fit `u64`
/// (or `i64` when negative) as a JSON string holding the same digits.
/// Literals with a fraction or exponent and in-range integers are unchanged,
/// so typed `u64`/`u32` fields deserialize exactly as before. Malformed input
/// is passed through for `serde_json` to reject.
fn quote_wide_json_integers(input: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let mut output: Option<Vec<u8>> = None;
    let mut copied = 0;
    let mut index = 0;
    let mut in_string = false;
    while index < input.len() {
        let byte = input[index];
        if in_string {
            match byte {
                b'\\' => index += 2,
                b'"' => {
                    in_string = false;
                    index += 1;
                }
                _ => index += 1,
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte != b'-' && !byte.is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < input.len()
            && matches!(input[index], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        {
            index += 1;
        }
        let literal = &input[start..index];
        let digits = if literal[0] == b'-' {
            &literal[1..]
        } else {
            literal
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(literal) else {
            continue;
        };
        let fits = if literal[0] == b'-' {
            text.parse::<i64>().is_ok()
        } else {
            text.parse::<u64>().is_ok()
        };
        if fits {
            continue;
        }
        // Quoting must not turn malformed JSON into a valid string value
        // or object key. Leave invalid tokens for serde_json to reject.
        if digits.starts_with(b"0")
            || input[index..]
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                .is_some_and(|byte| *byte == b':')
        {
            continue;
        }
        let out = output.get_or_insert_with(|| Vec::with_capacity(input.len() + 16));
        out.extend_from_slice(&input[copied..start]);
        out.push(b'"');
        out.extend_from_slice(literal);
        out.push(b'"');
        copied = index;
    }
    match output {
        None => std::borrow::Cow::Borrowed(input),
        Some(mut out) => {
            out.extend_from_slice(&input[copied..]);
            std::borrow::Cow::Owned(out)
        }
    }
}

async fn parse_ord_text(
    response: reqwest::Response,
    operation: BackendOperationV1,
) -> Result<String, OrdError> {
    response
        .text()
        .await
        .map_err(|_| OrdError::invalid_response(operation))
}

#[derive(Clone, Debug)]
/// Lightweight client for ord-compatible REST APIs.
pub struct OrdClient {
    base_url: String,
    http_client: Client,
    bulk_inscriptions: bool,
    bounded_ancestry_assets: bool,
}

#[derive(Deserialize)]
struct AddressResponse {
    #[serde(default)]
    inscriptions: Vec<String>,
    #[serde(default)]
    outputs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_json_value_or_default")]
    runes_balances: serde_json::Value,
}

#[derive(Clone, Debug)]
/// Address-level view of inscription ids and related output references.
pub struct AddressAssetSnapshot {
    /// Inscription IDs reported for the address.
    pub inscription_ids: Vec<String>,
    /// Outpoint strings potentially carrying protected assets.
    pub outputs: Vec<String>,
    /// Aggregated rune balances for the address, when provided by the ord endpoint.
    pub rune_balances: Vec<RuneBalance>,
}

// The optional collector extension is private to the checkpoint-bound session.
// Never retain provider JSON, addresses or spend status. Cap the ordered ranges
// at 4 MiB per snapshot and respect the consumer's per-output segment bound.
const MAX_COLLECTOR_RANGES: usize = 262_144;
const MAX_OUTPUT_RANGES: usize = 16_384;
pub(super) struct Classification {
    pub(super) outpoint: String,
    pub(super) ranges: Option<Box<[(u64, u64)]>>,
    value: Option<u64>,
    protected: bool,
    pub(super) rare: Option<RareSatSummary>,
    pub(super) inscriptions: Vec<String>,
    runes: Vec<RuneBalance>,
}

pub(super) type Classifications = Vec<Arc<Classification>>;

#[derive(Default)]
pub(super) struct ResolutionHints<'a> {
    pub(super) identities: Option<&'a Identities>,
    pub(super) cached_inscriptions: Option<&'a CachedInscriptions>,
    pub(super) selection: Option<&'a BTreeMap<OutPoint, Option<String>>>,
}

#[derive(Deserialize)]
struct OutputResponse {
    #[serde(default)]
    indexed: Option<bool>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    outpoint: Option<String>,
    #[serde(default)]
    transaction: Option<String>,
    #[serde(default)]
    value: Option<u64>,
    #[serde(default)]
    sat_ranges: Option<Vec<(u64, u64)>>,
    #[serde(default)]
    inscriptions: Option<Vec<String>>,
    #[serde(default, rename = "spent", deserialize_with = "explicitly_unspent")]
    eligible_for_reuse: bool,
    #[serde(default, deserialize_with = "deserialize_json_value_or_default")]
    runes: serde_json::Value,
}

pub use crate::ordinals::types::{
    InscriptionContent, OutputDetails, RareSatLocation, RareSatSummary, ResolvedAssets,
};

#[derive(Deserialize)]
struct RuneInfoTermsResponse {
    #[serde(default, deserialize_with = "deserialize_json_value_or_default")]
    amount: serde_json::Value,
    #[serde(default, deserialize_with = "deserialize_json_value_or_default")]
    cap: serde_json::Value,
}

#[derive(Deserialize)]
struct RuneInfoEntryResponse {
    #[serde(default)]
    spaced_rune: Option<String>,
    #[serde(default)]
    divisibility: Option<u8>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default)]
    terms: Option<RuneInfoTermsResponse>,
}

#[derive(Deserialize)]
struct RuneInfoResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    entry: Option<RuneInfoEntryResponse>,
    #[serde(default)]
    mintable: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_json_value_or_default")]
    parent: serde_json::Value,
}

/// Renders a JSON number-or-string amount as a decimal string, tolerating both
/// shapes ord has used across versions. Returns `None` for anything that is
/// not a non-negative integer, so a rounded float never reaches callers.
fn json_amount_to_decimal_string(value: &serde_json::Value) -> Option<String> {
    amount_value_to_string(value)
}

fn json_parent_to_inscription_id(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) if !text.trim().is_empty() => Some(text.clone()),
        serde_json::Value::Object(map) => map
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OffersResponse {
    Wrapped { offers: Vec<String> },
    Bare(Vec<String>),
}

impl OutputResponse {
    fn has_protected_assets(&self) -> bool {
        self.inscriptions
            .as_ref()
            .is_some_and(|ids| !ids.is_empty())
            || value_has_entries(&self.runes)
            || self
                .sat_ranges
                .as_deref()
                .is_some_and(has_any_rare_sat_or_invalid)
    }

    fn into_output_details(self, requested_outpoint: &str) -> Result<OutputDetails, OrdError> {
        let address = self
            .address
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| OrdError::invalid_response(BackendOperationV1::Outputs))?;
        let value = self
            .value
            .ok_or_else(|| OrdError::invalid_response(BackendOperationV1::Outputs))?;
        let outpoint = self
            .outpoint
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| requested_outpoint.to_string());

        Ok(OutputDetails {
            outpoint,
            address,
            value,
            inscriptions: self.inscriptions.unwrap_or_default(),
            runes: self.runes,
        })
    }
}

fn checked_ceil_div(value: u64, divisor: u64) -> Option<u64> {
    value
        .checked_add(divisor.checked_sub(1)?)?
        .checked_div(divisor)
}

fn first_multiple_at_or_after(value: u64, period: u64) -> Option<u64> {
    checked_ceil_div(value, period)?.checked_mul(period)
}

/// Hard cap on materialized rare-sat locations per single output.
/// Real Bitcoin outputs carry at most a few thousand block-first sats; late-epoch
/// ranges (e.g. Epoch 32 where subsidy == 1 sat) from a malformed or adversarial
/// Ord response would otherwise materialize 210k+ entries and OOM WASM/mobile.
pub(crate) const MAX_RARE_SAT_LOCATIONS_PER_OUTPUT: u64 = 10_000;

/// O(ranges * 33) allocation-free check for whether any range contains a
/// non-common sat. Fails safe (`true`, treating the output as protected) if an
/// arithmetic overflow occurs on malformed input.
fn has_any_rare_sat_or_invalid(ranges: &[(u64, u64)]) -> bool {
    for &(range_start, range_end) in ranges {
        if range_start >= range_end {
            continue;
        }
        for epoch_number in 0..33u32 {
            let epoch = Epoch(epoch_number);
            let epoch_start = epoch.starting_sat().n();
            let epoch_end = Epoch(epoch_number + 1).starting_sat().n();
            let start = range_start.max(epoch_start);
            let end = range_end.min(epoch_end);
            if start >= end {
                continue;
            }
            let subsidy = epoch.subsidy();
            if subsidy == 0 {
                continue;
            }
            let Some(first_index) = checked_ceil_div(start - epoch_start, subsidy) else {
                return true;
            };
            let last_index = (end - 1 - epoch_start) / subsidy;
            if first_index <= last_index {
                return true;
            }
        }
    }
    false
}

/// Classify non-common sats without iterating over every sat in an output.
/// A non-common sat is the first sat of a block, so each epoch can be reduced
/// to a closed interval of block heights and checked arithmetically.
/// Fails closed if the rare-sat count exceeds [`MAX_RARE_SAT_LOCATIONS_PER_OUTPUT`]
/// before materializing locations, preventing OOM/DoS on late-epoch ranges.
fn classify_rare_sats_bounded(
    ranges: &[(u64, u64)],
) -> Result<Option<RareSatSummary>, &'static str> {
    let mut count = 0u64;
    let mut highest = Rarity::Common;
    let mut sats = Vec::new();
    let mut range_base_offset = 0u64;

    for &(range_start, range_end) in ranges {
        for epoch_number in 0..33u32 {
            let epoch = Epoch(epoch_number);
            let epoch_start = epoch.starting_sat().n();
            let epoch_end = Epoch(epoch_number + 1).starting_sat().n();
            let start = range_start.max(epoch_start);
            let end = range_end.min(epoch_end);
            if start >= end {
                continue;
            }

            let subsidy = epoch.subsidy();
            if subsidy == 0 {
                continue;
            }
            let first_index = checked_ceil_div(start - epoch_start, subsidy)
                .ok_or("rare-sat-classification-overflow")?;
            let last_index = (end - 1 - epoch_start) / subsidy;
            if first_index > last_index {
                continue;
            }
            let epoch_hits = last_index - first_index + 1;
            count = count
                .checked_add(epoch_hits)
                .ok_or("rare-sat-classification-overflow")?;
            if count > MAX_RARE_SAT_LOCATIONS_PER_OUTPUT {
                return Err("rare-sat-count-exceeds-limit");
            }

            let first_height = u64::from(epoch.starting_height().n()) + first_index;
            let last_height = u64::from(epoch.starting_height().n()) + last_index;
            let candidate_rarity = if first_height == 0 {
                Rarity::Mythic
            } else if first_multiple_at_or_after(first_height, 1_260_000)
                .ok_or("rare-sat-classification-overflow")?
                <= last_height
            {
                Rarity::Legendary
            } else if first_multiple_at_or_after(first_height, 210_000)
                .ok_or("rare-sat-classification-overflow")?
                <= last_height
            {
                Rarity::Epic
            } else if first_multiple_at_or_after(first_height, 2_016)
                .ok_or("rare-sat-classification-overflow")?
                <= last_height
            {
                Rarity::Rare
            } else {
                Rarity::Uncommon
            };
            if candidate_rarity > highest {
                highest = candidate_rarity;
            }

            sats.reserve(epoch_hits as usize);
            for index in first_index..=last_index {
                let number = epoch_start
                    .checked_add(
                        index
                            .checked_mul(subsidy)
                            .ok_or("rare-sat-classification-overflow")?,
                    )
                    .ok_or("rare-sat-classification-overflow")?;
                let offset = range_base_offset
                    .checked_add(
                        number
                            .checked_sub(range_start)
                            .ok_or("rare-sat-classification-overflow")?,
                    )
                    .ok_or("rare-sat-classification-overflow")?;
                let rarity = Sat(number).rarity();
                sats.push(RareSatLocation {
                    number,
                    offset,
                    rarity: rarity.to_string(),
                });
            }
        }
        range_base_offset = range_base_offset
            .checked_add(
                range_end
                    .checked_sub(range_start)
                    .ok_or("rare-sat-classification-overflow")?,
            )
            .ok_or("rare-sat-classification-overflow")?;
    }

    Ok((count > 0).then(|| RareSatSummary {
        count,
        highest_rarity: highest.to_string(),
        sats,
    }))
}

#[cfg(test)]
fn classify_rare_sats(ranges: &[(u64, u64)]) -> Option<RareSatSummary> {
    classify_rare_sats_bounded(ranges).ok().flatten()
}

pub(crate) fn validate_sat_ranges(
    outpoint: &str,
    ranges: Option<&[(u64, u64)]>,
    returned_value: Option<u64>,
    trusted_value: u64,
) -> Result<RareSatSummary, OrdError> {
    let value = returned_value.ok_or_else(|| {
        let _ = outpoint;
        OrdError::RareSatProtectionUnverified {
            reason: "missing-output-value",
        }
    })?;
    if value != trusted_value {
        return Err(OrdError::RareSatProtectionUnverified {
            reason: "wallet-value-mismatch",
        });
    }
    let ranges = ranges.ok_or(OrdError::RareSatProtectionUnverified {
        reason: "sat-ranges-missing",
    })?;
    if trusted_value > 0 && ranges.is_empty() {
        return Err(OrdError::RareSatProtectionUnverified {
            reason: "sat-ranges-empty",
        });
    }

    let mut sorted = ranges.to_vec();
    sorted.sort_unstable_by_key(|range| range.0);
    let mut total = 0u64;
    let mut previous_end = None;
    for &(start, end) in &sorted {
        if start >= end || end > Sat::SUPPLY {
            return Err(OrdError::RareSatProtectionUnverified {
                reason: "sat-range-invalid",
            });
        }
        if previous_end.is_some_and(|previous| start < previous) {
            return Err(OrdError::RareSatProtectionUnverified {
                reason: "sat-ranges-overlap",
            });
        }
        total = total
            .checked_add(end - start)
            .ok_or(OrdError::RareSatProtectionUnverified {
                reason: "sat-range-size-overflow",
            })?;
        previous_end = Some(end);
    }
    if total != trusted_value {
        return Err(OrdError::RareSatProtectionUnverified {
            reason: "sat-range-coverage-mismatch",
        });
    }

    // `sat_ranges` are ordered by their position in the output's sat stream.
    // The sorted copy above is only for overlap validation; classification
    // must retain the source order so every reported offset stays exact.
    let classified = classify_rare_sats_bounded(ranges)
        .map_err(|reason| OrdError::RareSatProtectionUnverified { reason })?;
    Ok(classified.unwrap_or(RareSatSummary {
        count: 0,
        highest_rarity: Rarity::Common.to_string(),
        sats: Vec::new(),
    }))
}

fn explicitly_unspent<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    // Older providers omitted this field. They remain usable for the base
    // classification, but never supply reusable collector evidence.
    Ok(serde_json::Value::deserialize(deserializer)?.as_bool() == Some(false))
}

fn deserialize_json_value_or_default<'de, D>(deserializer: D) -> Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<serde_json::Value>::deserialize(deserializer)?.unwrap_or(serde_json::Value::Null))
}

fn value_has_entries(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Array(items) => !items.is_empty(),
        serde_json::Value::Object(map) => !map.is_empty(),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Bool(flag) => *flag,
        serde_json::Value::Number(_) => true,
    }
}

fn parse_offers_payload(body: &str) -> Result<Vec<String>, OrdError> {
    let parsed: OffersResponse = serde_json::from_str(body)
        .map_err(|_| OrdError::invalid_response(BackendOperationV1::Offers))?;

    Ok(match parsed {
        OffersResponse::Wrapped { offers } | OffersResponse::Bare(offers) => offers,
    })
}

fn canonical_decimal_digits(value: &str) -> Option<String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let trimmed = value.trim_start_matches('0');
    if trimmed.is_empty() {
        Some("0".to_string())
    } else {
        Some(trimmed.to_string())
    }
}

fn amount_value_to_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(raw) => canonical_decimal_digits(raw.trim()),
        serde_json::Value::Number(number) => canonical_decimal_digits(&number.to_string()),
        _ => None,
    }
}

fn add_decimal_strings(lhs: &str, rhs: &str) -> Option<String> {
    let lhs_digits = canonical_decimal_digits(lhs)?;
    let rhs_digits = canonical_decimal_digits(rhs)?;

    let lhs_bytes = lhs_digits.as_bytes();
    let rhs_bytes = rhs_digits.as_bytes();
    let mut i = lhs_bytes.len();
    let mut j = rhs_bytes.len();
    let mut carry: u8 = 0;
    let mut output: Vec<u8> = Vec::with_capacity(lhs_bytes.len().max(rhs_bytes.len()) + 1);

    while i > 0 || j > 0 || carry > 0 {
        let left = if i > 0 {
            i -= 1;
            lhs_bytes[i] - b'0'
        } else {
            0
        };
        let right = if j > 0 {
            j -= 1;
            rhs_bytes[j] - b'0'
        } else {
            0
        };
        let sum = left + right + carry;
        output.push((sum % 10) + b'0');
        carry = sum / 10;
    }

    output.reverse();
    String::from_utf8(output).ok()
}

fn merge_rune_balances(entries: impl IntoIterator<Item = RuneBalance>) -> Vec<RuneBalance> {
    let mut merged: BTreeMap<String, RuneBalance> = BTreeMap::new();

    for entry in entries {
        if entry.rune.trim().is_empty() {
            continue;
        }
        let Some(normalized_amount) = canonical_decimal_digits(&entry.amount) else {
            continue;
        };

        if let Some(existing) = merged.get_mut(&entry.rune) {
            if let Some(sum) = add_decimal_strings(&existing.amount, &normalized_amount) {
                existing.amount = sum;
            }
            if existing.divisibility.is_none() {
                existing.divisibility = entry.divisibility;
            }
            if existing.symbol.is_none() {
                existing.symbol = entry.symbol;
            }
            if existing.id.is_none() {
                existing.id = entry.id;
            }
            continue;
        }

        merged.insert(
            entry.rune.clone(),
            RuneBalance {
                rune: entry.rune,
                amount: normalized_amount,
                divisibility: entry.divisibility,
                symbol: entry.symbol,
                id: entry.id,
            },
        );
    }

    merged.into_values().collect()
}

fn parse_runes_balances_value(value: &serde_json::Value) -> Vec<RuneBalance> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => Vec::new(),
        serde_json::Value::Array(items) => {
            let parsed =
                items
                    .iter()
                    .filter_map(|item| match item {
                        serde_json::Value::Array(tuple) if tuple.len() >= 2 => {
                            let rune = tuple.first().and_then(serde_json::Value::as_str)?.trim();
                            if rune.is_empty() {
                                return None;
                            }
                            let amount = amount_value_to_string(tuple.get(1)?)?;
                            let symbol = tuple.get(2).and_then(serde_json::Value::as_str).and_then(
                                |value| {
                                    let trimmed = value.trim();
                                    if trimmed.is_empty() {
                                        None
                                    } else {
                                        Some(trimmed.to_string())
                                    }
                                },
                            );
                            Some(RuneBalance {
                                rune: rune.to_string(),
                                amount,
                                divisibility: None,
                                symbol,
                                id: None,
                            })
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
            merge_rune_balances(parsed)
        }
        serde_json::Value::Object(map) => {
            let parsed = map
                .iter()
                .filter_map(|(rune, meta)| {
                    let rune_name = rune.trim();
                    if rune_name.is_empty() {
                        return None;
                    }

                    match meta {
                        serde_json::Value::Object(obj) => {
                            let amount = obj.get("amount").and_then(amount_value_to_string)?;
                            let divisibility = obj
                                .get("divisibility")
                                .and_then(serde_json::Value::as_u64)
                                .and_then(|value| u8::try_from(value).ok());
                            let symbol = obj
                                .get("symbol")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|value| {
                                    let trimmed = value.trim();
                                    if trimmed.is_empty() {
                                        None
                                    } else {
                                        Some(trimmed.to_string())
                                    }
                                });
                            Some(RuneBalance {
                                rune: rune_name.to_string(),
                                amount,
                                divisibility,
                                symbol,
                                id: None,
                            })
                        }
                        other => {
                            let amount = amount_value_to_string(other)?;
                            Some(RuneBalance {
                                rune: rune_name.to_string(),
                                amount,
                                divisibility: None,
                                symbol: None,
                                id: None,
                            })
                        }
                    }
                })
                .collect::<Vec<_>>();
            merge_rune_balances(parsed)
        }
    }
}

impl OrdClient {
    /// CPFP observations have a hard read budget, including chunked responses.
    pub(crate) async fn get_bounded_cpfp_height(&self) -> Result<u32, OrdError> {
        let response = send_ord_request(
            self.http_client
                .get(format!("{}/blockheight", self.base_url)),
            BackendOperationV1::BlockHeight,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::BlockHeight)?;
        let invalid = || OrdError::invalid_response(BackendOperationV1::BlockHeight);
        if response.content_length().is_some_and(|size| size > 128) {
            return Err(invalid());
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| invalid())?;
            if chunk.len() > 128usize.saturating_sub(bytes.len()) {
                return Err(invalid());
            }
            bytes.extend_from_slice(&chunk);
        }
        std::str::from_utf8(&bytes)
            .map_err(|_| invalid())?
            .trim()
            .parse()
            .map_err(|_| invalid())
    }
    /// Operation-local classification for confirmed roots spent only by the
    /// pending CPFP ancestry. No host can construct the resulting authority.
    pub(crate) async fn verify_clean_cpfp_roots(
        &self,
        roots: &BTreeMap<OutPoint, bitcoin::TxOut>,
        network: bitcoin::Network,
    ) -> Result<bool, OrdError> {
        #[derive(Deserialize)]
        struct Root {
            indexed: bool,
            address: String,
            outpoint: OutPoint,
            transaction: bitcoin::Txid,
            value: u64,
            sat_ranges: Vec<(u64, u64)>,
            inscriptions: Vec<String>,
            runes: serde_json::Value,
        }
        const LIMIT: usize = 2 * 1024 * 1024;
        let invalid = || OrdError::invalid_response(BackendOperationV1::Outputs);
        if roots.is_empty() || roots.len() > 64 {
            return Err(invalid());
        }
        let response = send_ord_request(
            self.http_client
                .post(format!("{}/outputs", self.base_url))
                .header("Accept", "application/json")
                .json(&roots.keys().map(ToString::to_string).collect::<Vec<_>>()),
            BackendOperationV1::Outputs,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::Outputs)?;
        if response
            .content_length()
            .is_some_and(|size| size > LIMIT as u64)
        {
            return Err(invalid());
        }
        let mut chunks = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|_| invalid())?;
            if chunk.len() > LIMIT.saturating_sub(bytes.len()) {
                return Err(invalid());
            }
            bytes.extend_from_slice(&chunk);
        }
        let replies: Vec<Root> = from_ord_json_slice(&bytes).map_err(|_| invalid())?;
        if replies.len() != roots.len() {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        let mut protected = false;
        for reply in replies {
            let expected = roots.get(&reply.outpoint).ok_or_else(invalid)?;
            let no_runes = match &reply.runes {
                serde_json::Value::Object(entries) => entries.is_empty(),
                serde_json::Value::Array(entries) => entries.is_empty(),
                _ => false,
            };
            if !seen.insert(reply.outpoint)
                || !reply.indexed
                || reply.transaction != reply.outpoint.txid
                || reply.value != expected.value.to_sat()
                || reply.sat_ranges.len() > 4096
            {
                return Err(invalid());
            }
            let address = reply
                .address
                .parse::<bitcoin::Address<_>>()
                .map_err(|_| invalid())?
                .require_network(network)
                .map_err(|_| invalid())?;
            if address.script_pubkey() != expected.script_pubkey {
                return Err(invalid());
            }
            protected |= !reply.inscriptions.is_empty()
                || !no_runes
                || validate_sat_ranges(
                    &reply.outpoint.to_string(),
                    Some(&reply.sat_ranges),
                    Some(reply.value),
                    expected.value.to_sat(),
                )?
                .count
                    != 0;
        }
        Ok(!protected)
    }
    /// Create a new client with the given base URL.
    pub(crate) fn configured_base_url(&self) -> &str {
        &self.base_url
    }

    pub fn new(base_url: String) -> Self {
        // Reqwest pools connections by origin. Only the default transport
        // is shared, never an Ord capability, response or wallet observation.
        #[cfg(not(target_arch = "wasm32"))]
        let http_client = if reqwest::Url::parse(&base_url)
            .is_ok_and(|url| url.username().is_empty() && url.password().is_none())
        {
            static HTTP: std::sync::OnceLock<Client> = std::sync::OnceLock::new();
            HTTP.get_or_init(Client::new).clone()
        } else {
            Client::new()
        };
        #[cfg(target_arch = "wasm32")]
        let http_client = Client::new();
        Self {
            base_url,
            http_client,
            bulk_inscriptions: false,
            bounded_ancestry_assets: false,
        }
    }

    /// Operation-local limits; do not cap ordinary wallet holdings at 128.
    pub(crate) fn with_bounded_ancestry_assets(mut self) -> Self {
        self.bounded_ancestry_assets = true;
        self
    }

    /// Fetch inscription ids and output references for an address.
    pub async fn get_address_asset_snapshot(
        &self,
        address: &str,
    ) -> Result<AddressAssetSnapshot, OrdError> {
        let url = format!("{}/address/{}", self.base_url, address);

        let response = send_ord_request(
            self.http_client
                .get(&url)
                .header("Accept", "application/json"),
            BackendOperationV1::AddressAssets,
        )
        .await?;

        if !response.status().is_success() {
            // 404 is fine, just empty
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(AddressAssetSnapshot {
                    inscription_ids: Vec::new(),
                    outputs: Vec::new(),
                    rune_balances: Vec::new(),
                });
            }
            ensure_ord_success(&response, BackendOperationV1::AddressAssets)?;
        }

        let data: AddressResponse =
            parse_ord_json(response, BackendOperationV1::AddressAssets).await?;

        Ok(AddressAssetSnapshot {
            inscription_ids: data.inscriptions,
            outputs: data.outputs,
            rune_balances: parse_runes_balances_value(&data.runes_balances),
        })
    }

    /// Fetch full inscription details for a single inscription id.
    pub async fn get_inscription_details(&self, id: &str) -> Result<Inscription, OrdError> {
        let details_url = format!("{}/inscription/{}", self.base_url, id);
        let details_resp = send_ord_request(
            self.http_client
                .get(&details_url)
                .header("Accept", "application/json"),
            BackendOperationV1::InscriptionDetails,
        )
        .await?;
        ensure_ord_success(&details_resp, BackendOperationV1::InscriptionDetails)?;
        parse_ord_json(details_resp, BackendOperationV1::InscriptionDetails).await
    }

    // Stream before deserialization on both native and WASM. Content-Length is
    // only an early rejection hint; chunked/decompressed bodies have the same cap.
    async fn parse_inscriptions_response<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
    ) -> Result<T, OrdError> {
        let invalid = || OrdError::invalid_response(BackendOperationV1::InscriptionDetails);
        if response
            .content_length()
            .is_some_and(|n| n > INSCRIPTIONS_RESPONSE_LIMIT as u64)
        {
            return Err(invalid());
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| invalid())?;
            if chunk.len() > INSCRIPTIONS_RESPONSE_LIMIT - bytes.len() {
                return Err(invalid());
            }
            bytes.extend_from_slice(&chunk);
        }
        from_ord_json_slice(&bytes).map_err(|_| invalid())
    }

    /// Opt in only after the caller has established this provider supports
    /// Ord's bounded POST /inscriptions API. Unknown/older providers retain
    /// individual reads; errors never change the selected transport or retry.
    #[must_use]
    pub fn with_bulk_inscriptions(mut self) -> Self {
        self.bulk_inscriptions = true;
        self
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    async fn get_inscriptions_bounded(&self, ids: &[String]) -> Result<Vec<Inscription>, OrdError> {
        self.get_inscriptions_bounded_with_concurrency(ids, 8).await
    }

    async fn get_inscriptions_bounded_with_concurrency(
        &self,
        ids: &[String],
        concurrency: usize,
    ) -> Result<Vec<Inscription>, OrdError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // Bound request size even for hostile output responses.
        if ids.iter().any(|id| {
            id.len() > 80
                || !id.split_once('i').is_some_and(|(tx, index)| {
                    tx.len() == 64
                        && tx.parse::<bitcoin::Txid>().is_ok()
                        && index.parse::<u32>().is_ok()
                        && index.parse::<u32>().is_ok_and(|n| n.to_string() == index)
                })
        }) || ids.iter().collect::<HashSet<_>>().len() != ids.len()
        {
            return Err(OrdError::invalid_response(
                BackendOperationV1::InscriptionDetails,
            ));
        }
        let bulk = self.bulk_inscriptions;
        if !bulk {
            // Replenish individual reads as they finish, while retaining input
            // order for stable presentation. There is no slow-chunk barrier.
            let jobs: Vec<(usize, String)> = ids.iter().cloned().enumerate().collect();
            let mut indexed: Vec<(usize, Inscription)> =
                stream::iter(jobs.into_iter().map(|(index, id)| async move {
                    let response = send_ord_request(
                        self.http_client
                            .get(format!("{}/inscription/{}", self.base_url, id))
                            .header("Accept", "application/json"),
                        BackendOperationV1::InscriptionDetails,
                    )
                    .await?;
                    ensure_ord_success(&response, BackendOperationV1::InscriptionDetails)?;
                    let detail: Inscription = Self::parse_inscriptions_response(response).await?;
                    if detail.id != id {
                        return Err(OrdError::invalid_response(
                            BackendOperationV1::InscriptionDetails,
                        ));
                    }
                    Ok((index, detail))
                }))
                .buffer_unordered(concurrency)
                .try_collect()
                .await?;
            indexed.sort_by_key(|(index, _)| *index);
            return Ok(indexed.into_iter().map(|(_, detail)| detail).collect());
        }
        // Preserve batch order even if the replies arrive out of order.
        // Every batch must independently cover the exact IDs it was sent.
        // Queue offsets so the native command future stays Send without copying IDs.
        let reads = stream::iter((0..ids.len()).step_by(INSCRIPTIONS_BATCH))
            .map(|start| async move {
                let chunk = &ids[start..(start + INSCRIPTIONS_BATCH).min(ids.len())];
                let response = send_ord_request(
                    self.http_client
                        .post(format!("{}/inscriptions", self.base_url))
                        .header("Accept", "application/json")
                        .json(chunk),
                    BackendOperationV1::InscriptionDetails,
                )
                .await?;
                ensure_ord_success(&response, BackendOperationV1::InscriptionDetails)?;
                let details: Vec<Inscription> = Self::parse_inscriptions_response(response).await?;
                let requested: HashSet<&str> = chunk.iter().map(String::as_str).collect();
                let returned: HashSet<&str> = details.iter().map(|i| i.id.as_str()).collect();
                if details.len() != chunk.len() || returned != requested {
                    return Err(OrdError::invalid_response(
                        BackendOperationV1::InscriptionDetails,
                    ));
                }
                Ok::<_, OrdError>(details)
            })
            .buffered(concurrency.clamp(1, 4));
        futures_util::pin_mut!(reads);
        let mut result = Vec::with_capacity(ids.len());
        while let Some(details) = reads.try_next().await? {
            result.extend(details);
        }
        Ok(result)
    }

    /// Fetch raw inscription content bytes for one inscription id.
    pub async fn get_inscription_content(&self, id: &str) -> Result<InscriptionContent, OrdError> {
        let url = format!("{}/content/{}", self.base_url, id);
        let response = send_ord_request(
            self.http_client.get(&url),
            BackendOperationV1::InscriptionContent,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::InscriptionContent)?;

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string);

        let bytes = response
            .bytes()
            .await
            .map_err(|_| OrdError::invalid_response(BackendOperationV1::InscriptionContent))?;

        Ok(InscriptionContent {
            content_type,
            bytes: bytes.to_vec(),
        })
    }

    /// Fetch and resolve all inscriptions currently attached to `address`.
    pub async fn get_inscriptions(&self, address: &str) -> Result<Vec<Inscription>, OrdError> {
        let snapshot = self.get_address_asset_snapshot(address).await?;

        let mut inscriptions = Vec::new();

        for id in snapshot.inscription_ids {
            inscriptions.push(self.get_inscription_details(&id).await?);
        }

        Ok(inscriptions)
    }

    /// Resolve rune balances for a single address.
    ///
    /// Prefers aggregated balances from `/address/<addr>` and falls back to
    /// deriving balances from each listed output when needed.
    pub async fn get_rune_balances(&self, address: &str) -> Result<Vec<RuneBalance>, OrdError> {
        let snapshot = self.get_address_asset_snapshot(address).await?;
        if !snapshot.rune_balances.is_empty() {
            return Ok(snapshot.rune_balances);
        }

        let mut collected = Vec::new();
        for outpoint_str in &snapshot.outputs {
            let output = self.get_output_response(outpoint_str).await?;
            collected.extend(parse_runes_balances_value(&output.runes));
        }

        Ok(merge_rune_balances(collected))
    }

    /// Resolve and aggregate rune balances across multiple addresses.
    pub async fn get_rune_balances_for_addresses(
        &self,
        addresses: &[String],
    ) -> Result<Vec<RuneBalance>, OrdError> {
        // Fetch per-address rune balances concurrently in bounded batches (was one address at a time,
        // which serialized in front of the inscription pass and delayed artifacts from showing).
        const RUNE_FETCH_BATCH: usize = 8;
        let mut collected = Vec::new();
        for batch in addresses.chunks(RUNE_FETCH_BATCH) {
            let futures = batch
                .iter()
                .map(|address| self.get_rune_balances(address.as_str()));
            for result in futures_util::future::join_all(futures).await {
                collected.extend(result?);
            }
        }
        Ok(merge_rune_balances(collected))
    }

    /// Fetch rune metadata from ord-compatible `/rune/<id-or-name>`.
    ///
    /// Accepts either the canonical `"block:tx"` ID or the (spaced or
    /// unspaced) rune name. Fails when the response carries no rune ID, since
    /// ID-less metadata cannot be joined to runestone edicts.
    pub async fn get_rune_info(&self, id_or_name: &str) -> Result<RuneInfo, OrdError> {
        self.fetch_rune_info(id_or_name, false).await
    }

    // Never treat compatibility defaults (such as a missing name) as a
    // verified name-to-ID mapping for subsequent wallet refreshes.
    async fn fetch_rune_info(
        &self,
        id_or_name: &str,
        for_cache: bool,
    ) -> Result<RuneInfo, OrdError> {
        let url = format!("{}/rune/{}", self.base_url, id_or_name);
        let response = send_ord_request(
            self.http_client
                .get(&url)
                .header("Accept", "application/json"),
            BackendOperationV1::RuneInfo,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::RuneInfo)?;
        let parsed: RuneInfoResponse = if self.bounded_ancestry_assets {
            Self::parse_inscriptions_response(response).await?
        } else {
            parse_ord_json(response, BackendOperationV1::RuneInfo).await?
        };

        let id = parsed
            .id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| OrdError::invalid_response(BackendOperationV1::RuneInfo))?;
        let entry = parsed.entry;
        if for_cache {
            let entry = entry.as_ref().ok_or_else(rune_cache::invalid)?;
            let name = entry
                .spaced_rune
                .as_deref()
                .ok_or_else(rune_cache::invalid)?;
            if rune_cache::name_key(name)? != rune_cache::name_key(id_or_name)?
                || entry.divisibility.is_none_or(|d| d > 38)
            {
                return Err(rune_cache::invalid());
            }
        }
        let spaced_rune = entry
            .as_ref()
            .and_then(|e| e.spaced_rune.clone())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| id_or_name.to_string());
        let terms = entry.as_ref().and_then(|e| e.terms.as_ref());

        Ok(RuneInfo {
            id,
            spaced_rune,
            divisibility: entry.as_ref().and_then(|e| e.divisibility).unwrap_or(0),
            symbol: entry.as_ref().and_then(|e| e.symbol.clone()),
            parent: json_parent_to_inscription_id(&parsed.parent),
            terms_amount: terms.and_then(|t| json_amount_to_decimal_string(&t.amount)),
            terms_cap: terms.and_then(|t| json_amount_to_decimal_string(&t.cap)),
            mintable: parsed.mintable.unwrap_or(false),
        })
    }

    /// An optional Ord capability. Unsupported endpoints can still perform
    /// fully fresh reads, but cannot establish or confirm a cache entry.
    pub(super) async fn matches_checkpoint(
        &self,
        block: bdk_chain::BlockId,
    ) -> Result<bool, OrdError> {
        let operation = BackendOperationV1::BlockHeight;
        let response = send_ord_request(
            self.http_client
                .get(format!("{}/blockhash/{}", self.base_url, block.height)),
            operation,
        )
        .await?;
        if matches!(response.status().as_u16(), 404 | 405 | 501) {
            return Ok(false);
        }
        ensure_ord_success(&response, operation)?;
        let mut stream = response.bytes_stream();
        let mut body = Vec::with_capacity(66);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| OrdError::invalid_response(operation))?;
            if chunk.len() > 66 - body.len() {
                return Err(OrdError::invalid_response(operation));
            }
            body.extend_from_slice(&chunk);
        }
        let hash = std::str::from_utf8(&body).map_err(|_| OrdError::invalid_response(operation))?;
        if hash.trim().parse::<bitcoin::BlockHash>().ok() != Some(block.hash) {
            return Err(OrdError::invalid_response(operation));
        }
        Ok(true)
    }

    /// Bulk-fetch output metadata for many outpoints in ONE request via ord's `POST /outputs`.
    /// Each returned entry carries its own `outpoint`, so callers can match results to requests.
    /// Internal helper for `resolve_assets_for_outpoints` (returns the crate-private response type).
    async fn get_outputs_bulk(
        &self,
        outpoints: &[String],
        require_complete_assets: bool,
    ) -> Result<Vec<OutputResponse>, OrdError> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let url = format!("{}/outputs", self.base_url);
        let response = send_ord_request(
            self.http_client
                .post(&url)
                .header("Accept", "application/json")
                .json(outpoints),
            BackendOperationV1::Outputs,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::Outputs)?;
        // Decode directly into typed rows so duplicate fields cannot silently
        // override a conflicting outpoint, value, spent flag or interval.
        let mut rows: Vec<OutputResponse> = if self.bounded_ancestry_assets {
            Self::parse_inscriptions_response(response).await?
        } else {
            parse_ord_json(response, BackendOperationV1::Outputs).await?
        };
        if require_complete_assets {
            let requested: HashSet<_> = outpoints.iter().map(String::as_str).collect();
            for entry in &mut rows {
                let inscriptions = entry
                    .inscriptions
                    .as_ref()
                    .ok_or_else(|| OrdError::invalid_response(BackendOperationV1::Outputs))?;
                if inscriptions.iter().any(String::is_empty) {
                    return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
                }
                let count = match &entry.runes {
                    serde_json::Value::Object(entries) => entries.len(),
                    serde_json::Value::Array(entries) => entries.len(),
                    _ => return Err(OrdError::invalid_response(BackendOperationV1::Outputs)),
                };
                if parse_runes_balances_value(&entry.runes).len() != count {
                    return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
                }
                entry.eligible_for_reuse &= entry
                    .outpoint
                    .as_deref()
                    .is_some_and(|op| requested.contains(op));
            }
        }
        Ok(rows)
    }

    /// Resolve all ordinal assets for the given wallet outpoints in as few requests as possible:
    /// one bulk `/outputs` pass (batched, concurrent) for inscription ids + runes + protected status,
    /// then bounded inscription detail batches for display metadata + satpoint offsets.
    ///
    /// Fails closed: if the bulk response does not cover every requested outpoint, returns an error so
    /// the ordinals state is never marked verified on partial data (a silently-missing output could
    /// hide a protected/inscribed UTXO from the send-safety set).
    #[allow(clippy::too_many_lines)] // One cohesive bulk-resolution pass.
    pub async fn resolve_assets_for_outpoints(
        &self,
        outpoints: &[String],
    ) -> Result<ResolvedAssets, OrdError> {
        self.resolve_assets_for_outpoints_inner(
            outpoints,
            None,
            None,
            ResolutionHints::default(),
            &mut Vec::new(),
        )
        .await
    }

    /// Resolve assets and rare-sat protection for wallet-owned UTXOs.
    ///
    /// Unlike the legacy outpoint-only API, this compares ord's output value
    /// and sat ranges with the wallet engine's trusted BDK value. Missing,
    /// duplicate, unexpected, or malformed results fail closed.
    pub async fn resolve_assets_for_utxos(
        &self,
        utxos: &[(String, u64)],
    ) -> Result<ResolvedAssets, OrdError> {
        let mut expected = HashMap::with_capacity(utxos.len());
        for (outpoint, value) in utxos {
            if expected.insert(outpoint.clone(), *value).is_some() {
                return Err(OrdError::RareSatProtectionUnverified {
                    reason: "duplicate-wallet-outpoint",
                });
            }
        }
        let outpoints: Vec<String> = utxos.iter().map(|(outpoint, _)| outpoint.clone()).collect();
        self.resolve_assets_for_outpoints_inner(
            &outpoints,
            Some(&expected),
            None,
            ResolutionHints::default(),
            &mut Vec::new(),
        )
        .await
    }

    pub(crate) async fn resolve_assets_for_owned_utxos(
        &self,
        utxos: &[(String, u64)],
        scripts: &HashMap<String, bitcoin::ScriptBuf>,
        network: bitcoin::Network,
    ) -> Result<ResolvedAssets, OrdError> {
        self.resolve_wallet_outputs(
            utxos,
            scripts,
            network,
            ResolutionHints::default(),
            &mut Vec::new(),
        )
        .await
    }

    pub(super) async fn resolve_wallet_outputs(
        &self,
        utxos: &[(String, u64)],
        scripts: &HashMap<String, bitcoin::ScriptBuf>,
        network: bitcoin::Network,
        hints: ResolutionHints<'_>,
        classes: &mut Classifications,
    ) -> Result<ResolvedAssets, OrdError> {
        let expected: HashMap<String, u64> = utxos.iter().cloned().collect();
        if expected.len() != utxos.len() || scripts.len() != expected.len() {
            return Err(OrdError::InvalidRequest);
        }
        let outpoints: Vec<String> = utxos.iter().map(|(op, _)| op.clone()).collect();
        self.resolve_assets_for_outpoints_inner(
            &outpoints,
            Some(&expected),
            Some((scripts, network)),
            hints,
            classes,
        )
        .await
    }

    #[allow(clippy::too_many_lines)] // One cohesive bulk-resolution pass.
    async fn resolve_assets_for_outpoints_inner(
        &self,
        outpoints: &[String],
        expected_values: Option<&HashMap<String, u64>>,
        expected_scripts: Option<(&HashMap<String, bitcoin::ScriptBuf>, bitcoin::Network)>,
        hints: ResolutionHints<'_>,
        classes: &mut Classifications,
    ) -> Result<ResolvedAssets, OrdError> {
        let ResolutionHints {
            identities,
            cached_inscriptions,
            selection,
        } = hints;
        if outpoints.is_empty() && classes.is_empty() {
            return Ok(ResolvedAssets::default());
        }

        // 1. Bulk outputs, batched + concurrent.
        // Own each small request batch so the bounded stream's future remains
        // `Send` for native Tauri commands (borrowed slice futures are not
        // higher-ranked over every input lifetime).
        let batches: Vec<Vec<String>> = outpoints
            .chunks(OUTPUTS_BATCH)
            .map(<[String]>::to_vec)
            .collect();
        let chunks: Vec<Vec<OutputResponse>> =
            stream::iter(batches.into_iter().map(|batch| async move {
                self.get_outputs_bulk(&batch, expected_values.is_some())
                    .await
            }))
            .buffer_unordered(OUTPUTS_MAX_CONCURRENCY)
            .try_collect()
            .await?;
        let mut entries: Vec<OutputResponse> = chunks.into_iter().flatten().collect();

        // Coverage check (fail closed): every requested outpoint must be present in the response.
        let returned: HashSet<&str> = entries
            .iter()
            .filter_map(|e| e.outpoint.as_deref())
            .collect();
        for requested in outpoints {
            if !returned.contains(requested.as_str()) {
                if expected_values.is_some() {
                    return Err(OrdError::RareSatProtectionUnverified {
                        reason: "bulk-result-outpoint-missing",
                    });
                }
                return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
            }
        }
        let mut rare_sat_outpoints = HashMap::new();
        if expected_values.is_some() {
            if entries.len() != outpoints.len() || returned.len() != outpoints.len() {
                return Err(OrdError::RareSatProtectionUnverified {
                    reason: "bulk-result-cardinality-mismatch",
                });
            }
            for entry in &mut entries {
                let outpoint =
                    entry
                        .outpoint
                        .as_deref()
                        .ok_or(OrdError::RareSatProtectionUnverified {
                            reason: "bulk-result-outpoint-missing",
                        })?;
                let expected_value = expected_values
                    .and_then(|values| values.get(outpoint))
                    .copied()
                    .ok_or(OrdError::RareSatProtectionUnverified {
                        reason: "bulk-result-outpoint-unexpected",
                    })?;
                if entry.indexed != Some(true) {
                    return Err(OrdError::RareSatProtectionUnverified {
                        reason: "output-not-indexed",
                    });
                }
                let parsed = outpoint.parse::<OutPoint>().map_err(|_| {
                    OrdError::RareSatProtectionUnverified {
                        reason: "output-outpoint-invalid",
                    }
                })?;
                if entry.transaction.as_deref() != Some(&parsed.txid.to_string()) {
                    return Err(OrdError::RareSatProtectionUnverified {
                        reason: "output-transaction-mismatch",
                    });
                }
                if let Some((scripts, network)) = expected_scripts {
                    let script = scripts.get(outpoint).ok_or(OrdError::InvalidRequest)?;
                    // Older compatible providers may omit address; validated chain tx bytes
                    // still bind ownership. A provided address must match exactly.
                    if let Some(address) = &entry.address {
                        let actual = address
                            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                            .map_err(|_| OrdError::invalid_response(BackendOperationV1::Outputs))?
                            .require_network(network)
                            .map_err(|_| OrdError::invalid_response(BackendOperationV1::Outputs))?;
                        if actual.script_pubkey() != *script {
                            return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
                        }
                        if entry.eligible_for_reuse {
                            entry.eligible_for_reuse = actual.to_string() == *address;
                        }
                    }
                }
                let summary = validate_sat_ranges(
                    outpoint,
                    entry.sat_ranges.as_deref(),
                    entry.value,
                    expected_value,
                )?;
                if summary.count > 0 {
                    rare_sat_outpoints.insert(parsed, summary);
                }
            }
        }

        // Coverage above is strictly for the delta. Rebuild aggregate state
        // over the union, including cross-batch duplicate and metadata checks.
        let mut remaining = MAX_COLLECTOR_RANGES.saturating_sub(
            classes
                .iter()
                .filter_map(|class| class.ranges.as_deref())
                .map(<[_]>::len)
                .sum::<usize>(),
        );
        for entry in entries {
            let protected = if expected_values.is_some() {
                entry
                    .inscriptions
                    .as_ref()
                    .is_some_and(|ids| !ids.is_empty())
                    || value_has_entries(&entry.runes)
            } else {
                entry.has_protected_assets()
            };
            let outpoint = entry.outpoint.unwrap_or_default();
            let rare = outpoint
                .parse::<OutPoint>()
                .ok()
                .and_then(|op| rare_sat_outpoints.remove(&op));
            // The complete wallet path above has already authenticated the
            // transaction, value, coverage, script and ordered subsidy points.
            // Collector reuse additionally requires the exact canonical address.
            let ranges = if entry.eligible_for_reuse
                && entry.address.is_some()
                && expected_scripts.is_some()
            {
                entry
                    .sat_ranges
                    .filter(|ranges| ranges.len() <= remaining.min(MAX_OUTPUT_RANGES))
                    .map(|ranges| {
                        remaining -= ranges.len();
                        ranges.into_boxed_slice()
                    })
            } else {
                None
            };
            classes.push(Arc::new(Classification {
                outpoint,
                ranges,
                value: entry.value,
                protected,
                rare,
                inscriptions: entry.inscriptions.unwrap_or_default(),
                runes: parse_runes_balances_value(&entry.runes),
            }));
        }
        let mut protected_outpoints = HashSet::new();
        let mut inscription_ids: Vec<String> = Vec::new();
        let mut rune_balances: Vec<RuneBalance> = Vec::new();
        let mut outpoint_rune_names: Vec<(OutPoint, Vec<(String, u128)>)> = Vec::new();
        for e in classes.iter() {
            let outpoint = e.outpoint.parse::<OutPoint>().ok();
            // Reject ineligible carriers and contaminated funding before any
            // inscription or rune metadata reads. Never expand an unexpected
            // multi-asset response into provider requests.
            if let Some(selection) = selection {
                let expected = outpoint
                    .and_then(|op| selection.get(&op))
                    .ok_or(OrdError::InvalidRequest)?;
                if e.inscriptions != expected.as_slice()
                    || !e.runes.is_empty()
                    || e.rare.is_some()
                    || e.ranges.is_none()
                {
                    return Err(OrdError::InvalidRequest);
                }
            }
            if let (Some(op), Some(summary)) = (outpoint, &e.rare) {
                rare_sat_outpoints.insert(op, summary.clone());
                protected_outpoints.insert(op);
            }
            if e.protected {
                if let Some(op) = outpoint {
                    protected_outpoints.insert(op);
                }
            }
            if self.bounded_ancestry_assets
                && inscription_ids
                    .len()
                    .checked_add(e.inscriptions.len())
                    .is_none_or(|n| n > 128)
            {
                return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
            }
            inscription_ids.extend(e.inscriptions.iter().cloned());
            let entry_balances = &e.runes;
            if let Some(op) = outpoint {
                let mut held: Vec<(String, u128)> = Vec::new();
                for balance in entry_balances {
                    let Ok(amount) = balance.amount.parse::<u128>() else {
                        return Err(OrdError::invalid_response(BackendOperationV1::Outputs));
                    };
                    held.push((balance.rune.clone(), amount));
                }
                if !held.is_empty() {
                    outpoint_rune_names.push((op, held));
                }
            }
            rune_balances.extend(entry_balances.iter().cloned());
        }

        // 2b. Resolve metadata (incl. the ID the runestone protocol uses) for
        // every distinct rune name seen. Fails closed: a rune UTXO whose ID
        // cannot be resolved would otherwise simulate as rune-free, which is
        // the burn-masking failure mode.
        let mut distinct_names: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for (_, held) in &outpoint_rune_names {
            for (name, _) in held {
                let key = if identities.is_some() {
                    rune_cache::name_key(name)?
                } else {
                    name.clone()
                };
                if seen.insert(key) {
                    distinct_names.push(name.clone());
                }
            }
        }
        if self.bounded_ancestry_assets && distinct_names.len() > 128 {
            return Err(OrdError::invalid_response(BackendOperationV1::RuneInfo));
        }
        // Build expected output locations before fetching details so duplicate IDs
        // fail closed immediately and checkpoint-verified inscriptions on unchanged
        // outpoints can reuse cached metadata without a network round-trip.
        let mut locations = HashMap::new();
        for entry in classes.iter() {
            for id in &entry.inscriptions {
                let op = entry.outpoint.parse::<OutPoint>().map_err(|_| {
                    OrdError::invalid_response(BackendOperationV1::InscriptionDetails)
                })?;
                if locations.insert(id.as_str(), (op, entry.value)).is_some() {
                    return Err(OrdError::invalid_response(
                        BackendOperationV1::InscriptionDetails,
                    ));
                }
            }
        }
        let mut cached_hits: HashMap<String, Inscription> = HashMap::new();
        let mut missing_inscription_ids: Vec<String> = Vec::new();
        for id in &inscription_ids {
            let (op, value) = locations[id.as_str()];
            let hit = cached_inscriptions.and_then(|cache| {
                let entry = cache.get(id)?;
                (entry.id == *id
                    && entry.satpoint.outpoint == op
                    && entry.value == value
                    && value.is_none_or(|v| entry.satpoint.offset < v))
                .then(|| entry.clone())
            });
            if let Some(entry) = hit {
                cached_hits.insert(id.clone(), entry);
            } else {
                missing_inscription_ids.push(id.clone());
            }
        }

        // Both metadata families depend on outputs, not on each other. Keep each
        // bounded and share the existing origin admission/cooldown budget.
        let rune_fetch = stream::iter(distinct_names.into_iter().map(|name| async move {
            if let Some(entries) = identities {
                let key = rune_cache::name_key(&name)?;
                if let Some(etching) = entries.get(&key) {
                    return Ok(etching.metadata());
                }
                return self.fetch_rune_info(&name, true).await;
            }
            self.get_rune_info(&name).await
        }))
        .buffer_unordered(4)
        .try_collect::<Vec<_>>();
        let (infos, fetched_inscriptions) = futures_util::future::try_join(
            rune_fetch,
            self.get_inscriptions_bounded_with_concurrency(&missing_inscription_ids, 4),
        )
        .await?;
        let mut fetched_by_id: HashMap<String, Inscription> = fetched_inscriptions
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect();
        let mut inscriptions = Vec::with_capacity(inscription_ids.len());
        for id in &inscription_ids {
            let item = cached_hits
                .remove(id)
                .or_else(|| fetched_by_id.remove(id))
                .ok_or_else(|| {
                    OrdError::invalid_response(BackendOperationV1::InscriptionDetails)
                })?;
            inscriptions.push(item);
        }
        let mut rune_infos = HashMap::new();
        let mut id_by_name = HashMap::new();
        for mut info in infos {
            if identities.is_some() {
                info.mintable = false;
                let key = rune_cache::name_key(&info.spaced_rune)?;
                if id_by_name.get(&key).is_some_and(|id| id != &info.id)
                    || rune_infos.get(&info.id).is_some_and(|old| old != &info)
                {
                    return Err(rune_cache::invalid());
                }
                id_by_name.insert(key, info.id.clone());
            }
            id_by_name.insert(info.spaced_rune.clone(), info.id.clone());
            rune_infos.insert(info.id.clone(), info);
        }
        // Compare every raw holding before merging. Otherwise a conflicting
        // symbol or divisibility on a second output would disappear.
        if identities.is_some() {
            for balance in &mut rune_balances {
                let key = rune_cache::name_key(&balance.rune)?;
                let id = id_by_name.get(&key).ok_or_else(rune_cache::invalid)?;
                let info = rune_infos.get(id).ok_or_else(rune_cache::invalid)?;
                rune_cache::check_balance(balance, info)?;
                balance.id = Some(id.clone());
                balance.rune.clone_from(&info.spaced_rune);
            }
        }
        // Some ord deployments key /outputs runes by unspaced name; bridge by
        // comparing names with spacers stripped when the direct match misses.
        let mut outpoint_runes: std::collections::HashMap<OutPoint, Vec<(String, u128)>> =
            std::collections::HashMap::new();
        for (op, held) in outpoint_rune_names {
            let mut resolved: Vec<(String, u128)> = Vec::new();
            for (name, amount) in held {
                let id = id_by_name.get(&name).cloned().or_else(|| {
                    let normalized: String = name.chars().filter(|c| *c != '•').collect();
                    id_by_name
                        .iter()
                        .find(|(candidate, _)| {
                            candidate.chars().filter(|c| *c != '•').collect::<String>()
                                == normalized
                        })
                        .map(|(_, id)| id.clone())
                });
                let Some(id) = id else {
                    return Err(OrdError::invalid_response(BackendOperationV1::RuneInfo));
                };
                resolved.push((id, amount));
            }
            outpoint_runes.insert(op, resolved);
        }

        // Every detail (live or cached) must agree with the live output snapshot.
        for inscription in &inscriptions {
            let (op, value) = locations[inscription.id.as_str()];
            if inscription.satpoint.outpoint != op
                || value.is_some_and(|v| inscription.satpoint.offset >= v)
                || inscription.value.zip(value).is_some_and(|(a, b)| a != b)
            {
                return Err(OrdError::invalid_response(
                    BackendOperationV1::InscriptionDetails,
                ));
            }
        }

        // Back-fill canonical IDs onto the aggregated balances.
        let mut merged_balances = merge_rune_balances(rune_balances);
        for balance in &mut merged_balances {
            if balance.id.is_none() {
                balance.id = id_by_name.get(&balance.rune).cloned();
            }
        }

        Ok(ResolvedAssets {
            inscriptions,
            protected_outpoints,
            rare_sat_outpoints,
            rune_balances: merged_balances,
            outpoint_runes,
            rune_infos,
        })
    }

    /// Resolve protected outpoints for assets referenced by an address.
    pub async fn get_protected_outpoints(
        &self,
        address: &str,
    ) -> Result<HashSet<OutPoint>, OrdError> {
        let snapshot = self.get_address_asset_snapshot(address).await?;
        self.get_protected_outpoints_from_outputs(&snapshot.outputs)
            .await
    }

    /// Resolve protected outpoints from explicit outpoint strings.
    pub async fn get_protected_outpoints_from_outputs(
        &self,
        outputs: &[String],
    ) -> Result<HashSet<OutPoint>, OrdError> {
        let mut protected = HashSet::new();

        for outpoint_str in outputs {
            let output = self.get_output_response(outpoint_str).await?;

            if !output.has_protected_assets() {
                continue;
            }

            let outpoint = outpoint_str
                .as_str()
                .parse::<OutPoint>()
                .map_err(|_| OrdError::invalid_response(BackendOperationV1::Outputs))?;
            protected.insert(outpoint);
        }

        Ok(protected)
    }

    /// Fetch full output metadata for one outpoint from `/output/<outpoint>`.
    pub async fn get_output_details(&self, outpoint: &OutPoint) -> Result<OutputDetails, OrdError> {
        let requested_outpoint = outpoint.to_string();
        let response = self.get_output_response(&requested_outpoint).await?;
        response.into_output_details(&requested_outpoint)
    }

    /// Query ord server indexing height via `/blockheight`.
    pub async fn get_indexing_height(&self) -> Result<u32, OrdError> {
        let url = format!("{}/blockheight", self.base_url);
        let response =
            send_ord_request(self.http_client.get(&url), BackendOperationV1::BlockHeight).await?;
        ensure_ord_success(&response, BackendOperationV1::BlockHeight)?;
        let text = parse_ord_text(response, BackendOperationV1::BlockHeight).await?;
        text.trim()
            .parse::<u32>()
            .map_err(|_| OrdError::invalid_response(BackendOperationV1::BlockHeight))
    }

    /// Submit an offer PSBT to an ord-compatible `/offer` endpoint.
    pub async fn submit_offer_psbt(&self, psbt_base64: &str) -> Result<(), OrdError> {
        if psbt_base64.trim().is_empty() {
            return Err(OrdError::InvalidRequest);
        }

        let url = format!("{}/offer", self.base_url);
        let response = send_ord_request(
            self.http_client.post(&url).body(psbt_base64.to_string()),
            BackendOperationV1::Offers,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::Offers)?;

        Ok(())
    }

    /// Fetch submitted offer PSBTs from an ord-compatible `/offers` endpoint.
    pub async fn get_offer_psbts(&self) -> Result<Vec<String>, OrdError> {
        let url = format!("{}/offers", self.base_url);
        let response = send_ord_request(
            self.http_client
                .get(&url)
                .header("Accept", "application/json"),
            BackendOperationV1::Offers,
        )
        .await?;
        ensure_ord_success(&response, BackendOperationV1::Offers)?;
        let text = parse_ord_text(response, BackendOperationV1::Offers).await?;

        parse_offers_payload(&text)
    }

    async fn get_output_response(&self, outpoint: &str) -> Result<OutputResponse, OrdError> {
        let details_url = format!("{}/output/{}", self.base_url, outpoint);
        let details_resp = send_ord_request(
            self.http_client
                .get(&details_url)
                .header("Accept", "application/json"),
            BackendOperationV1::Outputs,
        )
        .await?;
        ensure_ord_success(&details_resp, BackendOperationV1::Outputs)?;
        parse_ord_json(details_resp, BackendOperationV1::Outputs).await
    }
}

// These are native-only tests (mockito has no wasm32 target); exclude them from the wasm
// test build so `wasm-pack test --node` can compile the crate.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
