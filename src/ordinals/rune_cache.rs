//! Only sealed holdings reads may populate this cache. An exported changeset,
//! host-supplied display data or a signing/review read is not proof of an etching.
use super::{OrdError, RuneBalance, RuneInfo};
use crate::backend_error::BackendOperationV1;
use bdk_chain::{BlockId, CheckPoint};
use bitcoin::Network;
use std::collections::HashMap;

pub(super) type Identities = HashMap<String, Etching>;

/// Deliberately cannot represent mintability, amounts held or ownership.
pub(super) struct Etching {
    id: String,
    spaced_rune: String,
    divisibility: u8,
    symbol: Option<String>,
    parent: Option<String>,
    terms_amount: Option<String>,
    terms_cap: Option<String>,
}

impl Etching {
    pub(super) fn metadata(&self) -> RuneInfo {
        RuneInfo {
            id: self.id.clone(),
            spaced_rune: self.spaced_rune.clone(),
            divisibility: self.divisibility,
            symbol: self.symbol.clone(),
            parent: self.parent.clone(),
            terms_amount: self.terms_amount.clone(),
            terms_cap: self.terms_cap.clone(),
            // This path never establishes permission to mint. Reviews fetch it live.
            mintable: false,
        }
    }
}

pub(super) fn invalid() -> OrdError {
    OrdError::invalid_response(BackendOperationV1::RuneInfo)
}

pub(super) fn name_key(name: &str) -> Result<String, OrdError> {
    // The largest u128 rune has 28 letters. Bound the spacer bit shifts
    // before parsing, including on untrusted provider data.
    const MAX_LETTERS: usize = 28;
    const MAX_BYTES: usize = MAX_LETTERS + (MAX_LETTERS - 1) * '•'.len_utf8();
    if name.len() > MAX_BYTES
        || name.bytes().filter(u8::is_ascii_uppercase).count() > MAX_LETTERS
        || name.is_empty()
    {
        return Err(invalid());
    }
    let spaced = name
        .parse::<ordinals::SpacedRune>()
        .map_err(|_| invalid())?;
    if spaced.to_string() != name {
        return Err(invalid());
    }
    Ok(spaced.rune.to_string())
}

pub(super) fn check_balance(balance: &RuneBalance, info: &RuneInfo) -> Result<(), OrdError> {
    if (balance.rune != info.spaced_rune && balance.rune != name_key(&info.spaced_rune)?)
        || balance.divisibility.is_some_and(|d| d != info.divisibility)
        || balance
            .symbol
            .as_ref()
            .is_some_and(|s| Some(s) != info.symbol.as_ref())
    {
        return Err(invalid());
    }
    Ok(())
}

/// Bounded by the current holdings. Keep the last successful checkpoint, not
/// merely a height or a confirmation count. A missing checkpoint is a miss.
pub(crate) struct RuneCache {
    provider: String,
    network: Network,
    anchor: BlockId,
    entries: Identities,
}

impl RuneCache {
    pub(super) fn new(
        provider: &str,
        network: Network,
        anchor: BlockId,
        infos: &HashMap<String, RuneInfo>,
    ) -> Result<Self, OrdError> {
        let mut entries = Identities::new();
        for info in infos.values() {
            let id = info.id.parse::<ordinals::RuneId>().map_err(|_| invalid())?;
            if id.block == 0
                || id.block > u64::from(anchor.height)
                || id.to_string() != info.id
                || info.divisibility > 38
            {
                return Err(invalid());
            }
            let entry = Etching {
                id: info.id.clone(),
                spaced_rune: info.spaced_rune.clone(),
                divisibility: info.divisibility,
                symbol: info.symbol.clone(),
                parent: info.parent.clone(),
                terms_amount: info.terms_amount.clone(),
                terms_cap: info.terms_cap.clone(),
            };
            if entries
                .insert(name_key(&info.spaced_rune)?, entry)
                .is_some()
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            provider: provider.to_owned(),
            network,
            anchor,
            entries,
        })
    }

    pub(super) fn eligible(
        &self,
        provider: &str,
        network: Network,
        tip: &CheckPoint,
    ) -> Option<&Identities> {
        (self.provider == provider
            && self.network == network
            && tip
                .get(self.anchor.height)
                .is_some_and(|cp| cp.block_id() == self.anchor))
        .then_some(&self.entries)
    }
}
