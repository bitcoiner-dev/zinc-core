//! Minimal address-scoped candidate reads. This is never signing authority or a reservation.
use crate::builder::{wasm_now_secs, ZincWallet};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, OutPoint};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DappUtxoError {
    #[error("utxos.invalid_request")]
    InvalidRequest,
    #[error("utxos.unavailable")]
    Unavailable,
    #[error("utxos.stale_page")]
    StalePage,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DappUtxoCursorV1 {
    pub snapshot: String,
    pub offset: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DappUtxoRequestV1 {
    pub version: u8,
    pub addresses: Vec<String>,
    pub limit: u16,
    pub cursor: Option<DappUtxoCursorV1>,
}
impl DappUtxoRequestV1 {
    pub fn from_json(json: &str) -> Result<Self, DappUtxoError> {
        if json.len() > 16 * 1024 {
            return Err(DappUtxoError::InvalidRequest);
        }
        serde_json::from_str(json).map_err(|_| DappUtxoError::InvalidRequest)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappUtxoV1 {
    pub txid: String,
    pub vout: u32,
    /// JSON number: Bitcoin's entire `MoneyRange` fits exactly in JS integers.
    pub value_sats: u64,
    pub script_pubkey: String,
    pub address: String,
    pub confirmed: bool,
    pub confirmations: u32,
    pub classification: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappUtxoPageV1 {
    pub version: u8,
    pub utxos: Vec<DappUtxoV1>,
    pub snapshot: String,
    pub next_cursor: Option<DappUtxoCursorV1>,
}
impl ZincWallet {
    pub fn dapp_cardinal_utxos(
        &self,
        request: &DappUtxoRequestV1,
    ) -> Result<DappUtxoPageV1, DappUtxoError> {
        if request.version != 1
            || request.addresses.is_empty()
            || request.addresses.len() > 16
            || !(1..=100).contains(&request.limit)
        {
            return Err(DappUtxoError::InvalidRequest);
        }
        let mut addresses = BTreeSet::new();
        for address in &request.addresses {
            if address.len() > 160 || !addresses.insert(address.clone()) {
                return Err(DappUtxoError::InvalidRequest);
            }
            let parsed = Address::from_str(address)
                .map_err(|_| DappUtxoError::InvalidRequest)?
                .require_network(self.network())
                .map_err(|_| DappUtxoError::InvalidRequest)?;
            if parsed.to_string() != *address {
                return Err(DappUtxoError::InvalidRequest);
            }
        }
        let now = wasm_now_secs();
        let scoped = self.transaction_scope_tip().is_some();
        let chain_observed = if scoped {
            self.ordinals_observed_at_unix
        } else {
            self.chain_observed_at_unix
        };
        if !self.signer.is_seed()
            || self.is_syncing
            || !(self.asset_state_is_current() || scoped)
            || [chain_observed, self.ordinals_observed_at_unix]
                .iter()
                .any(|time| time.is_none_or(|time| time > now || now.saturating_sub(time) > 120))
        {
            return Err(DappUtxoError::Unavailable);
        }
        let unavailable: BTreeSet<OutPoint> = self.unavailable_outpoints().into_iter().collect();
        let mut rows = Vec::new();
        let mut owned_addresses = BTreeSet::new();
        let tip = self.review_height();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            for unspent in self.current_unspent(wallet) {
                let address =
                    bitcoin::Address::from_script(&unspent.txout.script_pubkey, wallet.network())
                        .map_err(|_| DappUtxoError::Unavailable)?
                        .to_string();
                if !addresses.contains(&address) {
                    continue;
                }
                owned_addresses.insert(address.clone());
                let outpoint = unspent.outpoint;
                let confirmations = match unspent.chain_position {
                    bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                        tip.saturating_sub(anchor.block_id.height).saturating_add(1)
                    }
                    bdk_chain::ChainPosition::Unconfirmed { .. } => continue,
                };
                if !self.classified_outpoints.contains(&outpoint)
                    || unavailable.contains(&outpoint)
                    || self.inscribed_utxos.contains(&outpoint)
                    || self.rare_sat_outpoints.contains_key(&outpoint)
                    || self.outpoint_runes.contains_key(&outpoint)
                    || wallet
                        .get_tx(outpoint.txid)
                        .is_none_or(|tx| tx.tx_node.tx.is_coinbase() && confirmations < 100)
                {
                    continue;
                }
                let value = unspent.txout.value.to_sat();
                if value > 2_100_000_000_000_000 {
                    return Err(DappUtxoError::Unavailable);
                }
                rows.push(DappUtxoV1 {
                    txid: outpoint.txid.to_string(),
                    vout: outpoint.vout,
                    value_sats: value,
                    script_pubkey: unspent.txout.script_pubkey.to_hex_string(),
                    address,
                    confirmed: true,
                    confirmations,
                    classification: "cardinal-spendable".into(),
                });
            }
        }
        // Even an empty page must not silently accept an address from another
        // account. Derive only within the same active-account bounded lookup.
        for address in &addresses {
            if !owned_addresses.contains(address) && !self.owns_dapp_read_address(address) {
                return Err(DappUtxoError::InvalidRequest);
            }
        }
        if rows.len() > 10_000 {
            return Err(DappUtxoError::Unavailable);
        }
        rows.sort_by(|a, b| a.txid.cmp(&b.txid).then(a.vout.cmp(&b.vout)));
        if rows
            .windows(2)
            .any(|pair| pair[0].txid == pair[1].txid && pair[0].vout == pair[1].vout)
        {
            return Err(DappUtxoError::Unavailable);
        }
        let identity = self
            .vault_wallet
            .public_descriptor(bdk_wallet::KeychainKind::External)
            .to_string();
        let bytes = serde_json::to_vec(&(
            identity,
            self.network().to_string(),
            self.account_generation(),
            self.chain_state_generation(),
            self.asset_data_generation(),
            self.dapp_read_generation,
            self.chain_observed_at_unix,
            self.ordinals_observed_at_unix,
            addresses,
            &rows,
        ))
        .map_err(|_| DappUtxoError::Unavailable)?;
        let snapshot = sha256::Hash::hash(&bytes).to_string();
        let offset = if let Some(cursor) = &request.cursor {
            if cursor.snapshot != snapshot {
                return Err(DappUtxoError::StalePage);
            }
            if cursor.offset == 0 || cursor.offset >= rows.len() {
                return Err(DappUtxoError::InvalidRequest);
            }
            cursor.offset
        } else {
            0
        };
        let end = rows.len().min(offset + usize::from(request.limit));
        let next_cursor = (end < rows.len()).then(|| DappUtxoCursorV1 {
            snapshot: snapshot.clone(),
            offset: end,
        });
        Ok(DappUtxoPageV1 {
            version: 1,
            utxos: rows.drain(offset..end).collect(),
            snapshot,
            next_cursor,
        })
    }
}
