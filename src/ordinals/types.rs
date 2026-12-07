use crate::ordinals::error::OrdError;
use bitcoin::{OutPoint, Txid};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

/// a unique location for an ordinal, defined by an `OutPoint` and an offset.
/// Format: `txid:vout:offset`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Satpoint {
    /// Transaction outpoint containing the inscription.
    pub outpoint: OutPoint,
    /// Byte offset within the outpoint where the sat resides.
    pub offset: u64,
}

impl std::fmt::Display for Satpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.outpoint.txid, self.outpoint.vout, self.offset
        )
    }
}

impl FromStr for Satpoint {
    type Err = OrdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() < 3 {
            return Err(OrdError::InvalidData(format!(
                "Invalid satpoint format: {s}"
            )));
        }

        let txid = parts[0]
            .parse::<Txid>()
            .map_err(|e| OrdError::InvalidData(format!("Invalid txid in satpoint: {e}")))?;
        let vout = parts[1]
            .parse::<u32>()
            .map_err(|e| OrdError::InvalidData(format!("Invalid vout in satpoint: {e}")))?;
        let offset = parts[2]
            .parse::<u64>()
            .map_err(|e| OrdError::InvalidData(format!("Invalid offset in satpoint: {e}")))?;

        Ok(Satpoint {
            outpoint: OutPoint { txid, vout },
            offset,
        })
    }
}

/// Serialize `Satpoint` using canonical `txid:vout:offset` string format.
pub fn serialize_satpoint<S>(satpoint: &Satpoint, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&satpoint.to_string())
}

/// Deserialize `Satpoint` from canonical `txid:vout:offset` string format.
pub fn deserialize_satpoint<'de, D>(deserializer: D) -> Result<Satpoint, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Satpoint::from_str(&s).map_err(serde::de::Error::custom)
}

/// Core Inscription data model.
/// We map standard API fields to this struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inscription {
    /// The unique inscription ID (txid + i + index)
    pub id: String,

    /// The inscription number (sequential)
    pub number: i64,

    /// The location of the inscription
    #[serde(
        deserialize_with = "deserialize_satpoint",
        serialize_with = "serialize_satpoint"
    )]
    pub satpoint: Satpoint,

    /// MIME type of the content
    #[serde(default, rename = "content_type")]
    // Some APIs use "content_type", some "mime_type" - handler logic might be needed if they differ widely
    pub content_type: Option<String>,

    /// Postage value in sats (optional, usually inferred from output)
    pub value: Option<u64>,

    /// Content length in bytes
    pub content_length: Option<u64>,

    /// Creation timestamp
    pub timestamp: Option<u64>,
}

/// Read-only rune holding view derived from ord-compatible APIs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuneBalance {
    /// Rune name (for example `NO•ORDINARY•KIND`).
    pub rune: String,
    /// Raw integer amount serialized as a decimal string to preserve precision across WASM/JS.
    pub amount: String,
    /// Optional rune divisibility metadata from ord responses.
    pub divisibility: Option<u8>,
    /// Optional rune symbol metadata from ord responses.
    pub symbol: Option<String>,
    /// Canonical rune ID (`"block:tx"`) when resolved via rune metadata lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// Display-only holding metadata. An omitted `parent` is unknown; JSON null
/// means a resolved rune has no parent inscription. This view never supplies
/// mintability or outpoint classification to signing/protection logic.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuneBalanceDisplay {
    /// The authoritative holding amount and identity.
    #[serde(flatten)]
    pub balance: RuneBalance,
    /// Immutable parent icon metadata, when the wallet has resolved this rune.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<Option<String>>,
    /// Distinguish resolved absence from legacy display snapshots that used
    /// null for unknown metadata as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_resolved: Option<bool>,
}

/// Rune metadata resolved from ord-compatible `/rune/<id-or-name>` responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuneInfo {
    /// Canonical rune ID (`"block:tx"`).
    pub id: String,
    /// Spaced rune name (for example `DOG•GO•TO•THE•MOON`).
    pub spaced_rune: String,
    /// Divisibility (number of decimal places).
    pub divisibility: u8,
    /// Symbol, when declared by the etching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Parent inscription id, when the etching has one (used as the rune's icon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Per-mint amount from open-mint terms (base units, decimal string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_amount: Option<String>,
    /// Mint cap from open-mint terms (decimal string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_cap: Option<String>,
    /// Whether ord currently reports the rune as mintable.
    #[serde(default)]
    pub mintable: bool,
}

// Fallback for missing Satpoints (default to all zeros? Or option?)
// For now, in our tests, we provide it.
impl Default for Satpoint {
    fn default() -> Self {
        Satpoint {
            outpoint: OutPoint::null(),
            offset: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Exact non-common sat position within one wallet output.
pub struct RareSatLocation {
    /// Absolute ordinal sat number.
    pub number: u64,
    /// Zero-based sat offset inside the output.
    pub offset: u64,
    /// Ordinal rarity (`uncommon` through `mythic`).
    pub rarity: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Non-common sat summary for one wallet output.
pub struct RareSatSummary {
    /// Number of non-common sats in the output.
    pub count: u64,
    /// Highest Ordinal rarity present (`uncommon` through `mythic`).
    pub highest_rarity: String,
    /// Exact positions used by sat-aware builders and Ordinal Shield.
    pub sats: Vec<RareSatLocation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Full output details for ord-compatible `/output/<outpoint>` responses.
pub struct OutputDetails {
    /// Canonical outpoint string (`txid:vout`).
    pub outpoint: String,
    /// Encoded output address.
    pub address: String,
    /// Output value in satoshis.
    pub value: u64,
    /// Inscriptions currently attached to this output.
    pub inscriptions: Vec<String>,
    /// Runes payload as returned by ord.
    pub runes: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Raw inscription content payload fetched from `/content/<id>`.
pub struct InscriptionContent {
    /// Best-effort content type from HTTP response headers.
    pub content_type: Option<String>,
    /// Raw content bytes.
    pub bytes: Vec<u8>,
}

/// All ordinal assets resolved for a set of wallet outpoints in one bulk pass.
#[derive(Debug, Default)]
pub struct ResolvedAssets {
    /// Inscriptions held by the wallet (with display metadata + satpoint offsets).
    pub inscriptions: Vec<Inscription>,
    /// Outpoints holding an inscription or rune — the shield's protected (unspendable) set.
    pub protected_outpoints: HashSet<OutPoint>,
    /// Non-common sat summaries keyed by their protected outpoint.
    pub rare_sat_outpoints: HashMap<OutPoint, RareSatSummary>,
    /// Aggregated rune balances.
    pub rune_balances: Vec<RuneBalance>,
    /// Per-outpoint rune holdings keyed by rune ID `"block:tx"` (base units).
    pub outpoint_runes: HashMap<OutPoint, Vec<(String, u128)>>,
    /// Metadata for each distinct rune seen, keyed by rune ID.
    pub rune_infos: HashMap<String, RuneInfo>,
}
