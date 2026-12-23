//! Companion public-account export and phone-authoritative routine/transfer snapshots.

use super::tx::MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS;
use super::{wasm_now_secs, DerivationMode, ZincWallet};
use bdk_wallet::descriptor::{Descriptor, DescriptorPublicKey};
use bdk_wallet::KeychainKind;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use std::str::FromStr;
use zeroize::Zeroize;

/// Public, seed-recomputed material for one explicitly selected Companion account.
///
/// Callers cannot construct or mutate trusted export material:
///
/// ```compile_fail
/// use zinc_core::CompanionPublicAccountExport;
/// fn substitute(mut export: CompanionPublicAccountExport) {
///     export.account_index = 7;
/// }
/// ```
pub struct CompanionPublicAccountExport {
    /// Logical account selected by the Mobile user.
    account_index: u32,
    /// Master fingerprint used only as a descriptor-routing hint.
    master_fingerprint: [u8; 4],
    /// Checksummed BIP-86 external descriptor.
    taproot_external_descriptor: String,
    /// Checksummed BIP-86 internal descriptor.
    taproot_internal_descriptor: String,
    /// Mandatory checksummed BIP-84 external descriptor.
    payment_external_descriptor: String,
    /// Mandatory checksummed BIP-84 internal descriptor.
    payment_internal_descriptor: String,
    /// Full addresses independently derived from the four descriptors, in slot order.
    verification_addresses: Vec<String>,
}

impl CompanionPublicAccountExport {
    /// Logical account selected by the Mobile user.
    #[must_use]
    pub const fn account_index(&self) -> u32 {
        self.account_index
    }

    /// Master fingerprint used only as a descriptor-routing hint.
    #[must_use]
    pub const fn master_fingerprint(&self) -> &[u8; 4] {
        &self.master_fingerprint
    }

    /// Checksummed BIP-86 external descriptor.
    #[must_use]
    pub fn taproot_external_descriptor(&self) -> &str {
        &self.taproot_external_descriptor
    }

    /// Checksummed BIP-86 internal descriptor.
    #[must_use]
    pub fn taproot_internal_descriptor(&self) -> &str {
        &self.taproot_internal_descriptor
    }

    /// Mandatory checksummed BIP-84 external descriptor.
    #[must_use]
    pub fn payment_external_descriptor(&self) -> &str {
        &self.payment_external_descriptor
    }

    /// Mandatory checksummed BIP-84 internal descriptor.
    #[must_use]
    pub fn payment_internal_descriptor(&self) -> &str {
        &self.payment_internal_descriptor
    }

    /// Full addresses independently derived from descriptors, in slot order.
    #[must_use]
    pub fn verification_addresses(&self) -> &[String] {
        &self.verification_addresses
    }
}

impl Drop for CompanionPublicAccountExport {
    fn drop(&mut self) {
        self.master_fingerprint.zeroize();
        self.taproot_external_descriptor.zeroize();
        self.taproot_internal_descriptor.zeroize();
        self.payment_external_descriptor.zeroize();
        self.payment_internal_descriptor.zeroize();
        self.verification_addresses.zeroize();
    }
}

/// Descriptor branch proven by the unlocked wallet for one Companion fact.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompanionRoutineDescriptorSlot {
    /// BIP-86 external/receive branch.
    TaprootExternal,
    /// BIP-86 internal/change branch.
    TaprootInternal,
    /// BIP-84 external/receive branch.
    PaymentExternal,
    /// BIP-84 internal/change branch.
    PaymentInternal,
}

/// One clean, currently unspent input proven by the unlocked seed wallet.
pub struct CompanionRoutineInputFact {
    outpoint: bitcoin::OutPoint,
    txout: bitcoin::TxOut,
    slot: CompanionRoutineDescriptorSlot,
    derivation_index: u32,
}

impl CompanionRoutineInputFact {
    /// Exact outpoint requested by the canonical PSBT.
    #[must_use]
    pub const fn outpoint(&self) -> bitcoin::OutPoint {
        self.outpoint
    }

    /// Exact wallet-owned output from the current BDK UTXO set.
    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }

    /// Seed-derived descriptor branch that owns the output.
    #[must_use]
    pub const fn slot(&self) -> CompanionRoutineDescriptorSlot {
        self.slot
    }

    /// Logical descriptor index used by the Companion public bundle.
    #[must_use]
    pub const fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

/// One wallet-owned internal output proven directly from the exact PSBT.
pub struct CompanionRoutineChangeFact {
    vout: u32,
    slot: CompanionRoutineDescriptorSlot,
    derivation_index: u32,
}

impl CompanionRoutineChangeFact {
    /// Exact transaction output index.
    #[must_use]
    pub const fn vout(&self) -> u32 {
        self.vout
    }

    /// Seed-derived internal descriptor branch that owns the output.
    #[must_use]
    pub const fn slot(&self) -> CompanionRoutineDescriptorSlot {
        self.slot
    }

    /// Logical descriptor index used by the Companion public bundle.
    #[must_use]
    pub const fn derivation_index(&self) -> u32 {
        self.derivation_index
    }
}

/// One selected inscription resolved against the wallet's current verified
/// Ordinals state and owned BDK output set.
#[derive(Clone, PartialEq, Eq)]
pub struct InscriptionTransferInputFact {
    inscription_id: String,
    satpoint: crate::ordinals::types::Satpoint,
    txout: bitcoin::TxOut,
}

impl InscriptionTransferInputFact {
    #[must_use]
    pub fn inscription_id(&self) -> &str {
        &self.inscription_id
    }

    #[must_use]
    pub const fn satpoint(&self) -> &crate::ordinals::types::Satpoint {
        &self.satpoint
    }

    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }
}

/// One confirmed, wallet-owned, asset-free output eligible to pay transfer fees.
#[derive(Clone, PartialEq, Eq)]
pub struct InscriptionTransferFeeInputFact {
    outpoint: bitcoin::OutPoint,
    txout: bitcoin::TxOut,
}

impl InscriptionTransferFeeInputFact {
    #[must_use]
    pub const fn outpoint(&self) -> bitcoin::OutPoint {
        self.outpoint
    }

    #[must_use]
    pub const fn txout(&self) -> &bitcoin::TxOut {
        &self.txout
    }
}

/// Coherent native construction inputs for an inscription transfer.
///
/// The private fields prevent webview data from masquerading as a verified
/// wallet snapshot. Callers must re-check it against the wallet before
/// publishing a constructed result.
pub struct InscriptionTransferConstructionSnapshot {
    account_generation: u64,
    chain_state_generation: u64,
    inscriptions: Vec<InscriptionTransferInputFact>,
    fee_inputs: Vec<InscriptionTransferFeeInputFact>,
}

impl InscriptionTransferConstructionSnapshot {
    #[must_use]
    pub const fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    #[must_use]
    pub fn inscriptions(&self) -> &[InscriptionTransferInputFact] {
        &self.inscriptions
    }

    #[must_use]
    pub fn fee_inputs(&self) -> &[InscriptionTransferFeeInputFact] {
        &self.fee_inputs
    }
}

/// Coherent phone-wallet facts for one exact routine PSBT.
///
/// This type has no public constructor and cannot be cloned, debugged, or
/// serialized. It is minted only after the unlocked seed wallet proves the
/// active account, fresh matching chain/Ordinals generations, clean inputs,
/// and descriptor-owned internal outputs.
///
/// ```compile_fail
/// use zinc_core::CompanionRoutineWalletSnapshot;
/// fn fabricate() -> CompanionRoutineWalletSnapshot {
///     CompanionRoutineWalletSnapshot {
///         observed_at_unix: 0,
///         tip_hash: [0; 32],
///         chain_state_generation: 0,
///         inputs: vec![],
///         change_outputs: vec![],
///         protected_preview_ids: vec![],
///     }
/// }
/// ```
pub struct CompanionRoutineWalletSnapshot {
    observed_at_unix: u64,
    tip_hash: [u8; 32],
    chain_state_generation: u64,
    inputs: Vec<CompanionRoutineInputFact>,
    change_outputs: Vec<CompanionRoutineChangeFact>,
    protected_preview_ids: Vec<String>,
}

impl CompanionRoutineWalletSnapshot {
    /// Oldest authoritative observation used by this coherent snapshot.
    #[must_use]
    pub const fn observed_at_unix(&self) -> u64 {
        self.observed_at_unix
    }

    /// Current wallet-chain tip bound to the snapshot.
    #[must_use]
    pub const fn tip_hash(&self) -> &[u8; 32] {
        &self.tip_hash
    }

    /// Exact BDK generation classified by the Ordinals result.
    #[must_use]
    pub const fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    /// Clean input facts in exact PSBT input order.
    #[must_use]
    pub fn inputs(&self) -> &[CompanionRoutineInputFact] {
        &self.inputs
    }

    /// Wallet-owned internal outputs in transaction order.
    #[must_use]
    pub fn change_outputs(&self) -> &[CompanionRoutineChangeFact] {
        &self.change_outputs
    }

    /// Canonical IDs for up to three protected inscriptions which the exact
    /// transaction does not spend. The list is sorted and comes only from the
    /// phone's coherent Ordinals snapshot for this active account.
    #[must_use]
    pub fn protected_preview_ids(&self) -> &[String] {
        &self.protected_preview_ids
    }
}

impl Drop for CompanionRoutineWalletSnapshot {
    fn drop(&mut self) {
        self.tip_hash.zeroize();
        self.protected_preview_ids.zeroize();
    }
}

impl ZincWallet {
    /// Recompute one approved public account export directly from this unlocked seed wallet.
    ///
    /// No xpub, descriptor, path, script type, or verification address is accepted from
    /// the caller. Custom, legacy, nested-SegWit, hardware, and watch-only layouts fail closed.
    pub fn companion_public_account_export(
        &self,
        logical_account: u32,
    ) -> Result<CompanionPublicAccountExport, String> {
        const MAX_HARDENED_INDEX: u32 = 0x7fff_ffff;
        if logical_account > MAX_HARDENED_INDEX {
            return Err("Companion account index is out of range".to_string());
        }
        if !self.signer.is_seed() {
            return Err("Companion export requires an unlocked seed wallet".to_string());
        }
        let layout = self
            .signing_layout
            .ok_or_else(|| "Companion export requires a known seed layout".to_string())?;
        if layout.vault.purpose != 86 || layout.vault.script != crate::layout::ScriptKind::Tr {
            return Err("Companion export supports only BIP-86 taproot".to_string());
        }
        if layout.payment.is_some_and(|branch| {
            branch.purpose != 84 || branch.script != crate::layout::ScriptKind::Wpkh
        }) {
            return Err("Companion export supports only BIP-84 payments".to_string());
        }
        let network = self.vault_wallet.network();
        let (derivation_account, fixed_index) = layout.account_and_index(logical_account);
        let descriptor = |purpose: u32,
                          script: crate::layout::ScriptKind,
                          chain: u32|
         -> Result<String, String> {
            self.signer.derive_companion_public_descriptor(
                network,
                layout.derivation_mode,
                derivation_account,
                fixed_index,
                purpose,
                script,
                chain,
            )
        };
        let taproot_external = descriptor(86, crate::layout::ScriptKind::Tr, 0)?;
        let taproot_internal = descriptor(86, crate::layout::ScriptKind::Tr, 1)?;
        // Companion v1 always exports the BIP-84 payment pair alongside BIP-86,
        // even when the source profile currently presents a unified Taproot UI.
        // The descriptors are recomputed from the seed, never accepted from the layout.
        let payment_external = descriptor(84, crate::layout::ScriptKind::Wpkh, 0)?;
        let payment_internal = descriptor(84, crate::layout::ScriptKind::Wpkh, 1)?;
        let verify = |text: &str| -> Result<String, String> {
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(text)
                .map_err(|_| "Companion descriptor failed to parse".to_string())?;
            descriptor
                .at_derivation_index(0)
                .map_err(|_| "Companion descriptor derivation failed".to_string())?
                .derived_descriptor(&bitcoin::secp256k1::Secp256k1::verification_only())
                .map_err(|_| "Companion descriptor derivation failed".to_string())?
                .address(network)
                .map_err(|_| "Companion descriptor address failed".to_string())
                .map(|address| address.to_string())
        };
        let verification_addresses = vec![
            verify(&taproot_external)?,
            verify(&taproot_internal)?,
            verify(&payment_external)?,
            verify(&payment_internal)?,
        ];
        Ok(CompanionPublicAccountExport {
            account_index: logical_account,
            master_fingerprint: self.signer.seed_master_fingerprint()?,
            taproot_external_descriptor: taproot_external,
            taproot_internal_descriptor: taproot_internal,
            payment_external_descriptor: payment_external,
            payment_internal_descriptor: payment_internal,
            verification_addresses,
        })
    }

    /// Prove fresh phone-authoritative wallet facts for one exact routine PSBT.
    ///
    /// The caller supplies no prevout value, ownership path, asset state, or
    /// change classification. Those facts come only from this unlocked seed
    /// wallet's current BDK UTXO set and the verified Ordinals result for the
    /// same chain generation. The snapshot becomes unavailable after 120
    /// seconds, during sync, or whenever either state source is incomplete.
    pub fn companion_routine_wallet_snapshot(
        &self,
        logical_account: u32,
        psbt_bytes: &[u8],
    ) -> Result<CompanionRoutineWalletSnapshot, String> {
        const MAX_PSBT_BYTES: usize = 256 * 1024;
        if logical_account != self.account_index || logical_account >= crate::MAX_DISCOVERY_ACCOUNTS
        {
            return Err("Companion routine account does not match the active wallet".to_string());
        }
        if !self.signer.is_seed() || self.signing_layout.is_none() {
            return Err("Companion routine facts require an unlocked seed wallet".to_string());
        }
        if self.is_syncing || !self.asset_state_is_current() {
            return Err("Companion routine wallet facts are unavailable or stale".to_string());
        }
        let now_unix = wasm_now_secs();
        let chain_observed_at = self
            .chain_observed_at_unix
            .ok_or_else(|| "Companion chain facts have not been refreshed".to_string())?;
        let ordinals_observed_at = self
            .ordinals_observed_at_unix
            .ok_or_else(|| "Companion asset facts have not been refreshed".to_string())?;
        if chain_observed_at > now_unix
            || ordinals_observed_at > now_unix
            || now_unix.saturating_sub(chain_observed_at) > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
            || now_unix.saturating_sub(ordinals_observed_at)
                > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
        {
            return Err("Companion routine wallet facts are stale".to_string());
        }
        if psbt_bytes.is_empty() || psbt_bytes.len() > MAX_PSBT_BYTES {
            return Err("Companion routine PSBT is outside the accepted bound".to_string());
        }
        let psbt = Psbt::deserialize(psbt_bytes)
            .map_err(|_| "Companion routine PSBT could not be decoded".to_string())?;
        if psbt.serialize() != psbt_bytes {
            return Err("Companion routine PSBT is not canonical".to_string());
        }
        if psbt.unsigned_tx.input.is_empty()
            || psbt.unsigned_tx.input.len() > 256
            || psbt.unsigned_tx.output.is_empty()
            || psbt.unsigned_tx.output.len() > 64
        {
            return Err(
                "Companion routine transaction shape is outside the accepted bound".to_string(),
            );
        }
        let input_outpoints: std::collections::HashSet<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        if input_outpoints.len() != psbt.unsigned_tx.input.len()
            || input_outpoints.iter().any(bitcoin::OutPoint::is_null)
        {
            return Err("Companion routine transaction inputs are invalid".to_string());
        }

        let slot = |payment: bool, keychain: KeychainKind| match (payment, keychain) {
            (false, KeychainKind::External) => CompanionRoutineDescriptorSlot::TaprootExternal,
            (false, KeychainKind::Internal) => CompanionRoutineDescriptorSlot::TaprootInternal,
            (true, KeychainKind::External) => CompanionRoutineDescriptorSlot::PaymentExternal,
            (true, KeychainKind::Internal) => CompanionRoutineDescriptorSlot::PaymentInternal,
        };
        let companion_index = |child: u32| match self.derivation_mode {
            DerivationMode::Account => child,
            DerivationMode::Index => logical_account,
        };

        let mut available_inputs = std::collections::HashMap::new();
        for (wallet, payment) in std::iter::once((&self.vault_wallet, false))
            .chain(self.payment_wallet.as_ref().map(|wallet| (wallet, true)))
        {
            for unspent in self
                .current_unspent(wallet)
                .filter(|utxo| input_outpoints.contains(&utxo.outpoint))
            {
                let descriptor_slot = slot(payment, unspent.keychain);
                let expected_script_type = match descriptor_slot {
                    CompanionRoutineDescriptorSlot::TaprootExternal
                    | CompanionRoutineDescriptorSlot::TaprootInternal => {
                        unspent.txout.script_pubkey.is_p2tr()
                    }
                    CompanionRoutineDescriptorSlot::PaymentExternal
                    | CompanionRoutineDescriptorSlot::PaymentInternal => {
                        unspent.txout.script_pubkey.is_p2wpkh()
                    }
                };
                if !expected_script_type {
                    return Err("Companion routine input uses an unsupported script".to_string());
                }
                let fact = CompanionRoutineInputFact {
                    outpoint: unspent.outpoint,
                    txout: unspent.txout.clone(),
                    slot: descriptor_slot,
                    derivation_index: companion_index(unspent.derivation_index),
                };
                if available_inputs.insert(unspent.outpoint, fact).is_some() {
                    return Err("Companion routine input ownership is ambiguous".to_string());
                }
            }
        }

        let mut inputs = Vec::with_capacity(psbt.unsigned_tx.input.len());
        for input in &psbt.unsigned_tx.input {
            let outpoint = input.previous_output;
            if !self.classified_outpoints.contains(&outpoint)
                || self.inscribed_utxos.contains(&outpoint)
                || self.rare_sat_outpoints.contains_key(&outpoint)
                || self.outpoint_runes.contains_key(&outpoint)
            {
                return Err("Companion routine input is unclassified or asset-bearing".to_string());
            }
            inputs.push(available_inputs.remove(&outpoint).ok_or_else(|| {
                "Companion routine input is not currently unspent by this wallet".to_string()
            })?);
        }

        let mut change_outputs = Vec::new();
        for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
            for (wallet, payment) in std::iter::once((&self.vault_wallet, false))
                .chain(self.payment_wallet.as_ref().map(|wallet| (wallet, true)))
            {
                let Some((keychain, child)) =
                    wallet.derivation_of_spk(output.script_pubkey.clone())
                else {
                    continue;
                };
                if keychain == KeychainKind::Internal {
                    change_outputs.push(CompanionRoutineChangeFact {
                        vout: u32::try_from(index)
                            .map_err(|_| "Companion routine output index overflow".to_string())?,
                        slot: slot(payment, keychain),
                        derivation_index: companion_index(child),
                    });
                }
                break;
            }
        }

        let tip = self.vault_wallet.local_chain().tip();
        if tip.height() == 0 || tip.hash() == bitcoin::BlockHash::all_zeros() {
            return Err("Companion routine chain tip is unavailable".to_string());
        }
        let canonical_inscription_id = |value: &str| {
            let bytes = value.as_bytes();
            (66..=80).contains(&bytes.len())
                && bytes[..64]
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                && bytes[64] == b'i'
                && !bytes[65..].is_empty()
                && bytes[65..].iter().all(u8::is_ascii_digit)
                && (bytes.len() == 66 || bytes[65] != b'0')
        };
        let mut protected_preview_ids: Vec<String> = self
            .inscriptions
            .iter()
            .filter(|inscription| {
                self.inscribed_utxos
                    .contains(&inscription.satpoint.outpoint)
                    && canonical_inscription_id(&inscription.id)
            })
            .map(|inscription| inscription.id.clone())
            .collect();
        protected_preview_ids.sort();
        protected_preview_ids.dedup();
        protected_preview_ids.truncate(3);
        Ok(CompanionRoutineWalletSnapshot {
            observed_at_unix: chain_observed_at.min(ordinals_observed_at),
            tip_hash: tip.hash().to_byte_array(),
            chain_state_generation: self.chain_state_generation,
            inputs,
            change_outputs,
            protected_preview_ids,
        })
    }

    /// Resolve all authoritative facts needed to construct an inscription
    /// transfer without repeating Esplora and Ord lookups at review time.
    pub fn inscription_transfer_construction_snapshot(
        &self,
        inscription_ids: &[String],
    ) -> Result<InscriptionTransferConstructionSnapshot, String> {
        if inscription_ids.is_empty() {
            return Err("At least one inscription is required".to_string());
        }
        if self.is_syncing {
            return Err("Wallet sync is in progress".to_string());
        }
        if !self.asset_state_is_current() {
            return Err("Verified Ordinals state is not current".to_string());
        }
        let now_unix = wasm_now_secs();
        let chain_observed_at = self
            .chain_observed_at_unix
            .ok_or_else(|| "Wallet chain facts have not been refreshed".to_string())?;
        let ordinals_observed_at = self
            .ordinals_observed_at_unix
            .ok_or_else(|| "Verified Ordinals facts have not been refreshed".to_string())?;
        if chain_observed_at > now_unix
            || ordinals_observed_at > now_unix
            || now_unix.saturating_sub(chain_observed_at) > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
            || now_unix.saturating_sub(ordinals_observed_at)
                > MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS
        {
            return Err("Wallet construction facts are stale".to_string());
        }

        let mut seen_ids = std::collections::HashSet::new();
        let mut inscriptions = Vec::with_capacity(inscription_ids.len());
        let mut selected_outpoints = std::collections::HashSet::new();
        let owned_txouts = self.owned_txouts_map();
        let inscriptions_by_id: std::collections::HashMap<
            &str,
            &crate::ordinals::types::Inscription,
        > = self
            .inscriptions
            .iter()
            .map(|ins| (ins.id.as_str(), ins))
            .collect();
        for inscription_id in inscription_ids {
            if !seen_ids.insert(inscription_id.as_str()) {
                return Err("Inscription transfer IDs must be unique".to_string());
            }
            let inscription = inscriptions_by_id
                .get(inscription_id.as_str())
                .copied()
                .ok_or_else(|| {
                    format!("Inscription is not in the verified wallet state: {inscription_id}")
                })?;
            let outpoint = inscription.satpoint.outpoint;
            if !self.inscribed_utxos.contains(&outpoint) {
                return Err(format!(
                    "Inscription outpoint is not protected by the verified wallet state: {outpoint}"
                ));
            }
            let txout = owned_txouts.get(&outpoint).cloned().ok_or_else(|| {
                format!("Inscription output is no longer unspent by this wallet: {outpoint}")
            })?;
            if inscription
                .value
                .is_some_and(|value| value != txout.value.to_sat())
            {
                return Err(format!(
                    "Inscription postage does not match the owned output: {outpoint}"
                ));
            }
            selected_outpoints.insert(outpoint);
            inscriptions.push(InscriptionTransferInputFact {
                inscription_id: inscription.id.clone(),
                satpoint: inscription.satpoint.clone(),
                txout,
            });
        }

        let payment_script = self
            .peek_payment_address(0)
            .unwrap_or_else(|| self.peek_taproot_address(0))
            .script_pubkey();
        let mut fee_inputs = Vec::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
            for unspent in self.current_unspent(wallet) {
                let outpoint = unspent.outpoint;
                if !unspent.chain_position.is_confirmed()
                    || unspent.txout.script_pubkey != payment_script
                    || selected_outpoints.contains(&outpoint)
                    || !self.classified_outpoints.contains(&outpoint)
                    || self.inscribed_utxos.contains(&outpoint)
                    || self.rare_sat_outpoints.contains_key(&outpoint)
                    || self.outpoint_runes.contains_key(&outpoint)
                {
                    continue;
                }
                fee_inputs.push(InscriptionTransferFeeInputFact {
                    outpoint,
                    txout: unspent.txout,
                });
            }
        }
        fee_inputs.sort_by_key(InscriptionTransferFeeInputFact::outpoint);

        Ok(InscriptionTransferConstructionSnapshot {
            account_generation: self.account_generation,
            chain_state_generation: self.chain_state_generation,
            inscriptions,
            fee_inputs,
        })
    }

    /// Revalidate an earlier snapshot immediately before exposing its result.
    #[must_use]
    pub fn inscription_transfer_snapshot_is_current(
        &self,
        snapshot: &InscriptionTransferConstructionSnapshot,
    ) -> bool {
        if snapshot.account_generation != self.account_generation
            || snapshot.chain_state_generation != self.chain_state_generation
            || !self.asset_state_is_current()
        {
            return false;
        }
        let ids: Vec<String> = snapshot
            .inscriptions
            .iter()
            .map(|fact| fact.inscription_id.clone())
            .collect();
        self.inscription_transfer_construction_snapshot(&ids)
            .is_ok_and(|current| {
                current.inscriptions == snapshot.inscriptions
                    && current.fee_inputs == snapshot.fee_inputs
            })
    }
}
