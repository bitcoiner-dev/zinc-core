//! Account enumeration, balances, UTXO listing, and dApp address ownership.

use super::{
    Account, AddressScheme, DappAddressCandidate, OwnedAddressMatch, PaymentAddressType, UtxoItem,
    WalletBuilder, ZincBalance, ZincWallet, DEFAULT_DAPP_ADDRESS_SCAN_DEPTH, LOG_TARGET_BUILDER,
    MIN_SALVAGE_PADDING_SATS,
};
use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::address::{AddressType, NetworkUnchecked};
use bitcoin::Address;
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

// Borrowed for one display operation. Keep ID/offset pairs in inscription
// order, including reinscriptions, without a second long-lived wallet cache.
type InscriptionIndex<'a> =
    HashMap<bitcoin::OutPoint, Vec<&'a crate::ordinals::types::Inscription>>;

#[derive(Default)]
struct AddressHoldings {
    clean_btc_sats: u64,
    clean_confirmed_btc_sats: u64,
    protected_asset_count: u32,
    inscription_ids: Vec<String>,
}

impl ZincWallet {
    /// Return account summaries for the active wallet.
    pub fn get_accounts(&self, count: u32) -> Vec<Account> {
        self.accounts_in_range(0, count)
    }

    /// Derive a bounded page without deriving the preceding account prefix.
    /// Callers yield and check cancellation between pages; these identities
    /// carry no activity, discovery-completion or spendability assertion.
    pub fn get_account_range(&self, start: u32, count: u32) -> Result<Vec<Account>, String> {
        let end = start
            .checked_add(count)
            .ok_or("Invalid account preview range")?;
        if count == 0 || count > 8 || end > 100 {
            return Err("Invalid account preview range".into());
        }
        let accounts = self.accounts_in_range(start, end);
        if accounts.len() != count as usize
            || accounts
                .iter()
                .enumerate()
                .any(|(offset, account)| account.index != start + offset as u32)
        {
            return Err("Account preview range unavailable".into());
        }
        Ok(accounts)
    }

    fn accounts_in_range(&self, start: u32, end: u32) -> Vec<Account> {
        if let Some(address) = self.signer.watched_address() {
            let taproot_address = address.to_string();
            let taproot_public_key = self.get_taproot_public_key(0).unwrap_or_default();
            return vec![Account {
                index: self.account_index,
                label: format!("Account {}", self.account_index + 1),
                taproot_address: taproot_address.clone(),
                taproot_public_key: taproot_public_key.clone(),
                payment_address: Some(taproot_address),
                payment_public_key: Some(taproot_public_key),
            }];
        }
        if !self.signer.is_seed() {
            let taproot_address = self.peek_taproot_address(0).to_string();
            let taproot_public_key = self.get_taproot_public_key(0).unwrap_or_default();
            let (payment_address, payment_public_key) = if self.scheme == AddressScheme::Dual {
                (
                    self.peek_payment_address(0).map(|a| a.to_string()),
                    self.get_payment_public_key(0).ok(),
                )
            } else {
                (
                    Some(taproot_address.clone()),
                    Some(taproot_public_key.clone()),
                )
            };
            return vec![Account {
                index: self.account_index,
                label: format!("Account {}", self.account_index + 1),
                taproot_address,
                taproot_public_key,
                payment_address,
                payment_public_key,
            }];
        }
        let mut accounts = Vec::new();
        for i in start..end {
            let Some(seed_kind) = self.signer.clone_seed_kind() else {
                break;
            };
            let builder = WalletBuilder::new(self.vault_wallet.network())
                .kind(seed_kind)
                .with_scheme(self.scheme)
                .with_derivation_mode(self.derivation_mode)
                .with_payment_address_type(self.payment_address_type)
                .with_account_index(i);

            if let Ok(zwallet) = builder.build() {
                let taproot_address = zwallet.peek_taproot_address(0).to_string();
                let taproot_public_key = zwallet.get_taproot_public_key(0).unwrap_or_default();
                let (payment_address, payment_public_key) = if self.scheme == AddressScheme::Dual {
                    (
                        zwallet.peek_payment_address(0).map(|a| a.to_string()),
                        zwallet.get_payment_public_key(0).ok(),
                    )
                } else {
                    (
                        Some(taproot_address.clone()),
                        Some(taproot_public_key.clone()),
                    )
                };
                accounts.push(Account {
                    index: i,
                    label: format!("Account {}", i + 1),
                    taproot_address,
                    taproot_public_key,
                    payment_address,
                    payment_public_key,
                });
            }
        }
        accounts
    }

    /// Return raw combined BDK balance across taproot and payment wallets.
    pub fn get_raw_balance(&self) -> bdk_wallet::Balance {
        let vault_bal = self.current_balance(&self.vault_wallet);
        if let Some(payment_wallet) = &self.payment_wallet {
            let pay_bal = self.current_balance(payment_wallet);
            bdk_wallet::Balance {
                immature: vault_bal.immature + pay_bal.immature,
                trusted_pending: vault_bal.trusted_pending + pay_bal.trusted_pending,
                untrusted_pending: vault_bal.untrusted_pending + pay_bal.untrusted_pending,
                confirmed: vault_bal.confirmed + pay_bal.confirmed,
            }
        } else {
            vault_bal
        }
    }

    /// Return an ordinals-aware balance view for display and spend checks.
    pub fn get_balance(&self) -> ZincBalance {
        let raw = self.get_raw_balance();

        // Robust Approach:
        let calc_balance = |wallet: &Wallet| {
            let mut bal = bdk_wallet::Balance::default();
            for utxo in self.current_unspent(wallet) {
                if self.inscribed_utxos.contains(&utxo.outpoint) {
                    zinc_log_debug!(
                        target: LOG_TARGET_BUILDER,
                        "skipping inscribed UTXO while calculating balance: {:?}",
                        utxo.outpoint
                    );
                    continue;
                }
                match utxo.keychain {
                    KeychainKind::Internal | KeychainKind::External => {
                        // This UTXO is safe. Add to balance.
                        match utxo.chain_position {
                            bdk_chain::ChainPosition::Confirmed { .. } => {
                                bal.confirmed += utxo.txout.value;
                            }
                            bdk_chain::ChainPosition::Unconfirmed { .. } => {
                                bal.trusted_pending += utxo.txout.value;
                            }
                        }
                    }
                }
            }
            bal
        };

        let mut safe_bal = calc_balance(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            let p_bal = calc_balance(w);
            safe_bal.confirmed += p_bal.confirmed;
            safe_bal.trusted_pending += p_bal.trusted_pending;
            safe_bal.untrusted_pending += p_bal.untrusted_pending;
            safe_bal.immature += p_bal.immature;
        }

        let display_spendable = if let Some(payment_wallet) = &self.payment_wallet {
            calc_balance(payment_wallet)
        } else {
            safe_bal.clone()
        };

        ZincBalance {
            total: raw.clone(),
            spendable: safe_bal.clone(),
            display_spendable,
            inscribed: raw
                .confirmed
                .to_sat()
                .saturating_sub(safe_bal.confirmed.to_sat())
                + raw
                    .trusted_pending
                    .to_sat()
                    .saturating_sub(safe_bal.trusted_pending.to_sat()), // Estimate
        }
    }

    fn inscriptions_by_outpoint(&self) -> InscriptionIndex<'_> {
        let mut index = InscriptionIndex::new();
        for item in &self.inscriptions {
            index.entry(item.satpoint.outpoint).or_default().push(item);
        }
        index
    }

    /// List every wallet UTXO (taproot keychain, plus payment in dual mode), annotated for
    /// coin-control UIs: address, confirmations, inscription ids/offsets, and an estimate of
    /// salvageable cardinal sats. Spans all derived addresses in each keychain.
    /// A transaction-scoped signer exposes only selected outputs while its
    /// evidence is valid and no outputs after expiry or invalidation.
    pub fn list_utxos(&self) -> Vec<UtxoItem> {
        let tip = if self.transaction_inputs.is_some() {
            let Some((height, _)) = self.transaction_scope_tip() else {
                return Vec::new();
            };
            height
        } else {
            self.chain_tip_height()
        };
        let mut out = Vec::new();
        let index = self.inscriptions_by_outpoint();
        self.collect_utxos_from(&self.vault_wallet, "taproot", tip, &index, &mut out);
        if let Some(w) = &self.payment_wallet {
            self.collect_utxos_from(w, "payment", tip, &index, &mut out);
        }
        out
    }

    pub fn invalidate_interoperability_reviews(&mut self) {
        self.purchase_reviews.clear();
        self.generic_reviews.clear();
        self.generic_review_captures.clear();
        self.sale_reviews.clear();
        self.authorization_reviews.clear();
        self.dapp_read_generation = self.dapp_read_generation.wrapping_add(1);
    }

    pub(crate) fn owns_dapp_read_address(&self, address: &str) -> bool {
        Address::from_str(address)
            .ok()
            .and_then(|address| address.require_network(self.network()).ok())
            .is_some_and(|address| self.owns_output_script(&address.script_pubkey()))
    }

    /// Query only the active account's existing descriptor indexes, including spent
    /// receive and change scripts. This display helper does not derive/reveal keys,
    /// mutate persistence, perform network reads, or grant signing authority.
    /// A false result means absent from the current index, not globally unowned.
    pub fn indexed_address_ownership(&self, addresses: &[String]) -> Result<Vec<bool>, String> {
        if addresses.len() > 256 {
            return Err("Address ownership batch exceeds 256 entries".to_string());
        }
        addresses
            .iter()
            .map(|value| {
                if value.len() > 128 {
                    return Err("Invalid ownership address".to_string());
                }
                let address = Address::<NetworkUnchecked>::from_str(value)
                    .map_err(|_| "Invalid ownership address".to_string())?
                    .require_network(self.network())
                    .map_err(|_| "Ownership address network mismatch".to_string())?;
                Ok(match self.watched_address() {
                    Some(watched) => *watched == address,
                    None => self.owns_output_script(&address.script_pubkey()),
                })
            })
            .collect()
    }

    /// Return address-level candidates for dApp payment/ordinals role selection.
    ///
    /// External receive addresses are scanned for unused ordinals slots; internal/change
    /// addresses are included only when they already hold known UTXOs. Core owns eligibility
    /// so UI code does not infer safety from address strings or local UTXO summaries.
    pub fn dapp_address_candidates(&self, scan_depth: Option<u32>) -> Vec<DappAddressCandidate> {
        let scan_depth = scan_depth.unwrap_or(DEFAULT_DAPP_ADDRESS_SCAN_DEPTH).max(1);
        let index = self.inscriptions_by_outpoint();
        let mut out = self.collect_dapp_address_candidates_from(
            &self.vault_wallet,
            "taproot",
            "p2tr",
            86,
            scan_depth,
            &index,
        );

        if let Some(payment_wallet) = &self.payment_wallet {
            out.extend(self.collect_dapp_address_candidates_from(
                payment_wallet,
                "payment",
                self.payment_provider_address_type(),
                self.dual_payment_purpose(),
                scan_depth,
                &index,
            ));
        }

        out
    }

    fn collect_dapp_address_candidates_from(
        &self,
        wallet: &Wallet,
        wallet_role: &str,
        address_type: &str,
        purpose: u32,
        scan_depth: u32,
        index: &InscriptionIndex<'_>,
    ) -> Vec<DappAddressCandidate> {
        let scan_depth = if self.watch_index.is_some() || self.fixed_index().is_some() {
            1
        } else {
            scan_depth
        };
        // Group once per role, preserving the existing keychain/index order
        // and unused external addresses requested by the caller.
        let mut holdings: BTreeMap<_, _> = (0..scan_depth)
            .map(|offset| ((KeychainKind::External, offset), AddressHoldings::default()))
            .collect();
        for utxo in self.current_unspent(wallet) {
            let row = holdings
                .entry((utxo.keychain, utxo.derivation_index))
                .or_default();
            let items = index.get(&utxo.outpoint).map_or(&[][..], Vec::as_slice);
            if self.inscribed_utxos.contains(&utxo.outpoint) || !items.is_empty() {
                row.protected_asset_count = row
                    .protected_asset_count
                    .saturating_add(items.len().max(1) as u32);
                row.inscription_ids
                    .extend(items.iter().map(|item| item.id.clone()));
            } else {
                let value = utxo.txout.value.to_sat();
                row.clean_btc_sats = row.clean_btc_sats.saturating_add(value);
                if matches!(
                    utxo.chain_position,
                    bdk_chain::ChainPosition::Confirmed { .. }
                ) {
                    row.clean_confirmed_btc_sats =
                        row.clean_confirmed_btc_sats.saturating_add(value);
                }
            }
        }
        let mut out = Vec::with_capacity(holdings.len());
        let classification_complete = self.ordinals_verified && self.ordinals_metadata_complete;
        let is_taproot = address_type == "p2tr";
        let account = self.active_derivation_account();

        for ((keychain, absolute_index), row) in holdings {
            let address = if self.watch_index.is_some() {
                self.peek_taproot_address(0).to_string()
            } else {
                wallet
                    .peek_address(keychain, absolute_index)
                    .address
                    .to_string()
            };
            let chain = match keychain {
                KeychainKind::External => 0,
                KeychainKind::Internal => 1,
            };
            let keychain_label = match keychain {
                KeychainKind::External => "external",
                KeychainKind::Internal => "internal",
            };
            let public_key = self
                .derive_public_key_for_chain_internal(
                    purpose,
                    account,
                    chain,
                    self.key_index(absolute_index),
                )
                .ok();
            let AddressHoldings {
                clean_btc_sats,
                clean_confirmed_btc_sats,
                protected_asset_count,
                mut inscription_ids,
            } = row;
            inscription_ids.sort();
            inscription_ids.dedup();

            let has_clean_btc = clean_btc_sats > 0;
            let has_protected_assets = protected_asset_count > 0;
            let is_mixed = has_clean_btc && has_protected_assets;
            let eligible_payment =
                classification_complete && has_clean_btc && !has_protected_assets;
            let eligible_ordinals = classification_complete && is_taproot && !has_clean_btc;

            let payment_disabled_reason = if eligible_payment {
                None
            } else if !classification_complete {
                Some("Sync ordinals before connecting".to_string())
            } else if is_mixed {
                Some("Holds BTC and artifacts; split in coin control first".to_string())
            } else if has_protected_assets {
                Some("Holds inscriptions; split in coin control first".to_string())
            } else {
                Some("No spendable BTC".to_string())
            };

            let ordinals_disabled_reason = if eligible_ordinals {
                None
            } else if !classification_complete {
                Some("Sync ordinals before connecting".to_string())
            } else if !is_taproot {
                Some("Collectibles address must be Taproot".to_string())
            } else if is_mixed {
                Some("Holds BTC and artifacts; split in coin control first".to_string())
            } else if has_clean_btc {
                Some("Holds regular BTC; split in coin control first".to_string())
            } else {
                None
            };

            out.push(DappAddressCandidate {
                address,
                public_key,
                address_type: address_type.to_string(),
                wallet_role: wallet_role.to_string(),
                keychain: keychain_label.to_string(),
                derivation_index: self.key_index(absolute_index),
                clean_btc_sats,
                clean_confirmed_btc_sats,
                protected_asset_count,
                inscription_ids,
                classification_complete,
                eligible_payment,
                eligible_ordinals,
                payment_disabled_reason,
                ordinals_disabled_reason,
            });
        }
        out
    }

    fn payment_provider_address_type(&self) -> &'static str {
        match self.payment_address_type {
            PaymentAddressType::NativeSegwit => "p2wpkh",
            PaymentAddressType::NestedSegwit => "p2sh",
            PaymentAddressType::Legacy => "p2pkh",
        }
    }

    pub(crate) fn find_owned_address(
        &self,
        address: &str,
        scan_depth: u32,
    ) -> Option<OwnedAddressMatch> {
        self.find_owned_address_with_fallback(address, |wallet, script, purpose| {
            self.scan_owned_address_in_wallet(wallet, script, purpose, scan_depth)
        })
    }

    /// Resolve ownership from this wallet's descriptor index before deriving anything.
    /// Keep the fallback explicit so tests can enforce zero scans for indexed addresses
    /// without machine-dependent timing assertions. No caller-supplied path is trusted.
    pub(crate) fn find_owned_address_with_fallback(
        &self,
        address: &str,
        fallback: impl FnOnce(&Wallet, &bitcoin::ScriptBuf, u32) -> Option<OwnedAddressMatch>,
    ) -> Option<OwnedAddressMatch> {
        let address = Address::<NetworkUnchecked>::from_str(address)
            .ok()?
            .require_network(self.vault_wallet.network())
            .ok()?;
        let (wallet, purpose) = match address.address_type()? {
            AddressType::P2tr => (&self.vault_wallet, 86),
            AddressType::P2wpkh
                if self.payment_address_type == PaymentAddressType::NativeSegwit =>
            {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            AddressType::P2sh if self.payment_address_type == PaymentAddressType::NestedSegwit => {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            AddressType::P2pkh if self.payment_address_type == PaymentAddressType::Legacy => {
                (self.payment_wallet.as_ref()?, self.dual_payment_purpose())
            }
            _ => return None,
        };
        let script = address.script_pubkey();
        if let Some(index) = &self.watch_index {
            return index
                .index_of_spk(script)
                .map(|&(keychain, absolute_index)| OwnedAddressMatch {
                    purpose,
                    keychain,
                    absolute_index,
                });
        }
        if let Some((keychain, absolute_index)) = wallet.derivation_of_spk(script.clone()) {
            return Some(OwnedAddressMatch {
                purpose,
                keychain,
                absolute_index: self.key_index(absolute_index),
            });
        }
        fallback(wallet, &script, purpose)
    }

    /// Compatibility for valid addresses that have only been peeked or not yet
    /// discovered. Preserve the old receive/change ranges and known UTXO indices,
    /// but search only the matching script-type branch. Reuse each descriptor
    /// iterator and compare scripts instead of constructing address strings.
    pub(crate) fn scan_owned_address_in_wallet(
        &self,
        wallet: &Wallet,
        script: &bitcoin::ScriptBuf,
        purpose: u32,
        scan_depth: u32,
    ) -> Option<OwnedAddressMatch> {
        let scan_depth = if self.watch_index.is_some() || self.fixed_index().is_some() {
            1
        } else {
            scan_depth
        };
        let mut indexed_keychains: std::collections::BTreeSet<(KeychainKind, u32)> =
            std::collections::BTreeSet::new();
        for offset in 0..scan_depth.max(1) {
            indexed_keychains.insert((KeychainKind::External, offset));
            indexed_keychains.insert((KeychainKind::Internal, offset));
        }
        for utxo in self.current_unspent(wallet) {
            indexed_keychains.insert((utxo.keychain, utxo.derivation_index));
        }

        let mut external = wallet
            .spk_index()
            .unbounded_spk_iter(KeychainKind::External)?;
        let mut internal = wallet
            .spk_index()
            .unbounded_spk_iter(KeychainKind::Internal)?;
        let mut external_next = 0;
        let mut internal_next = 0;
        indexed_keychains
            .into_iter()
            .find_map(|(keychain, absolute_index)| {
                let (iter, next) = match keychain {
                    KeychainKind::External => (&mut external, &mut external_next),
                    KeychainKind::Internal => (&mut internal, &mut internal_next),
                };
                // BDK's nth skips directly to the requested child. Candidate
                // indices are sorted within each keychain by the BTreeSet.
                let (derived_index, candidate) =
                    iter.nth(absolute_index.saturating_sub(*next) as usize)?;
                *next = derived_index.saturating_add(1);
                if candidate == *script {
                    Some(OwnedAddressMatch {
                        purpose,
                        keychain,
                        absolute_index: self.key_index(absolute_index),
                    })
                } else {
                    None
                }
            })
    }

    /// Reveal selected dApp addresses so selections are included in persistence.
    pub fn confirm_dapp_address_selection(
        &mut self,
        payment_address: &str,
        ordinals_address: &str,
        scan_depth: Option<u32>,
    ) -> Result<(), String> {
        let scan_depth = scan_depth.unwrap_or(DEFAULT_DAPP_ADDRESS_SCAN_DEPTH).max(1);
        let payment_match = self
            .find_owned_address(payment_address, scan_depth)
            .ok_or_else(|| "Selected BTC address is not owned by this wallet".to_string())?;
        let ordinals_match = self
            .find_owned_address(ordinals_address, scan_depth)
            .ok_or_else(|| {
                "Selected collectibles address is not owned by this wallet".to_string()
            })?;

        self.reveal_address_match(payment_match)?;
        self.reveal_address_match(ordinals_match)?;
        Ok(())
    }

    fn reveal_address_match(&mut self, address_match: OwnedAddressMatch) -> Result<(), String> {
        let absolute_index = if self.watch_index.is_some() || self.fixed_index().is_some() {
            0
        } else {
            address_match.absolute_index
        };

        if address_match.purpose == 86 {
            let _revealed: Vec<_> = self
                .vault_wallet
                .reveal_addresses_to(address_match.keychain, absolute_index)
                .collect();
            return Ok(());
        }

        let payment_wallet = self
            .payment_wallet
            .as_mut()
            .ok_or_else(|| "Payment wallet not initialized".to_string())?;
        let _revealed: Vec<_> = payment_wallet
            .reveal_addresses_to(address_match.keychain, absolute_index)
            .collect();
        Ok(())
    }

    fn collect_utxos_from(
        &self,
        wallet: &Wallet,
        role: &str,
        tip: u32,
        index: &InscriptionIndex<'_>,
        out: &mut Vec<UtxoItem>,
    ) {
        for u in self.current_unspent(wallet) {
            let (confirmed, confirmations) = match &u.chain_position {
                bdk_chain::ChainPosition::Confirmed { anchor, .. } => (
                    true,
                    tip.saturating_sub(anchor.block_id.height).saturating_add(1),
                ),
                bdk_chain::ChainPosition::Unconfirmed { .. } => (false, 0),
            };

            let address = Address::from_script(&u.txout.script_pubkey, wallet.network())
                .ok()
                .map(|a| a.to_string());

            let is_inscribed = self.inscribed_utxos.contains(&u.outpoint);
            let (inscription_ids, inscription_offsets): (Vec<_>, Vec<_>) = index
                .get(&u.outpoint)
                .into_iter()
                .flatten()
                .map(|ins| (ins.id.clone(), ins.satpoint.offset))
                .unzip();
            let has_inscription = !inscription_ids.is_empty();
            let rare_sat_summary = self.rare_sat_outpoints.get(&u.outpoint);
            let has_rare_sats = rare_sat_summary.is_some();
            let rare_sat_count = rare_sat_summary.map_or(0, |summary| summary.count);
            let highest_rarity = rare_sat_summary.map(|summary| summary.highest_rarity.clone());
            let rare_sats = rare_sat_summary
                .map(|summary| summary.sats.clone())
                .unwrap_or_default();
            let value_sats = u.txout.value.to_sat();

            // Conservative estimate: only inscription-bearing UTXOs expose salvageable cardinal sats,
            // keeping MIN_SALVAGE_PADDING_SATS per inscription. Runes-only protected UTXOs report 0
            // (handled by dedicated flows). The Ordinal Shield re-verifies any salvage before signing.
            let cardinal_salvageable_sats = if has_inscription {
                value_sats.saturating_sub(inscription_ids.len() as u64 * MIN_SALVAGE_PADDING_SATS)
            } else {
                0
            };

            let keychain = match u.keychain {
                KeychainKind::Internal => "internal",
                KeychainKind::External => "external",
            };

            let runes = self
                .outpoint_runes
                .get(&u.outpoint)
                .map(|held| {
                    held.iter()
                        .map(|(id, amount)| self.enrich_rune_amount(id, *amount))
                        .collect()
                })
                .unwrap_or_default();

            out.push(UtxoItem {
                txid: u.outpoint.txid.to_string(),
                vout: u.outpoint.vout,
                value_sats,
                address,
                keychain: keychain.to_string(),
                wallet_role: role.to_string(),
                confirmed,
                confirmations,
                is_inscribed,
                has_inscription,
                has_rare_sats,
                rare_sat_count,
                highest_rarity,
                rare_sats,
                inscription_ids,
                inscription_offsets,
                cardinal_salvageable_sats,
                runes,
            });
        }
    }

    /// Resolve one of the wallet's own UTXOs (across taproot + payment keychains) to its `TxOut`.
    pub(crate) fn resolve_owned_txout(&self, op: &bitcoin::OutPoint) -> Option<bitcoin::TxOut> {
        let find = |w: &Wallet| {
            self.current_unspent(w)
                .find(|u| u.outpoint == *op)
                .map(|u| u.txout.clone())
        };
        find(&self.vault_wallet).or_else(|| self.payment_wallet.as_ref().and_then(find))
    }

    /// Build a single-pass `OutPoint -> TxOut` index across both keychains so
    /// multi-UTXO coin-control builders run in `O(U + K)` instead of `O(K * (T + U))`.
    pub(crate) fn owned_txouts_map(
        &self,
    ) -> std::collections::HashMap<bitcoin::OutPoint, bitcoin::TxOut> {
        let mut map = std::collections::HashMap::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
            for unspent in self.current_unspent(wallet) {
                map.insert(unspent.outpoint, unspent.txout);
            }
        }
        map
    }

    /// Build a single-pass `OutPoint -> sorted inscription offsets` index so
    /// multi-UTXO salvage/send builders avoid `O(K * I)` inscription rescans.
    pub(crate) fn inscription_offsets_by_outpoint(
        &self,
    ) -> std::collections::HashMap<bitcoin::OutPoint, Vec<u64>> {
        let mut map: std::collections::HashMap<bitcoin::OutPoint, Vec<u64>> =
            std::collections::HashMap::new();
        for ins in &self.inscriptions {
            map.entry(ins.satpoint.outpoint)
                .or_default()
                .push(ins.satpoint.offset);
        }
        for offsets in map.values_mut() {
            offsets.sort_unstable();
        }
        map
    }
}
