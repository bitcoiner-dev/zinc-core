//! Strictly read-only PSBT asset inspection across all wallet modes and PSBT states.
//!
//! Unlike signing reviews (`generic`, `purchase`, `sale`), inspection methods take `&self`,
//! work on Watch-only / `WatchAddress` / Hardware / Seed wallets and on unsigned, partially
//! signed, or fully finalized PSBTs, share the exact authenticated foreign-asset resolver
//! and Shield analysis engine, and **never** mutate wallet state, `classified_outpoints`,
//! or signing review bindings.

use super::purchase::{fresh, identity, UnconfirmedEvidence};
use crate::builder::{wasm_now_secs, ZincWallet};
use crate::ordinals::shield::{AnalysisResult, WarningLevel};
use crate::ordinals::types::ResolvedAssets;
use crate::review_authority::review_evidence_is_fresh;
use crate::review_facts::InputConfirmationStatus;
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{OutPoint, Psbt, Transaction, TxOut, Txid};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(feature = "network")]
use std::collections::BTreeSet;

const MAX_FOREIGN_INPUTS: usize = 32;

/// Read-only inspection verdict returned by [`ZincWallet::apply_psbt_inspection`].
///
/// Contains no signing binding (`review_id`) and cannot authorize any signing call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PsbtInspectionV1 {
    pub version: u8,
    /// `"verified"` when both wallet and foreign asset evidence are verified,
    /// or `"unverified"` when evidence is incomplete (always paired with
    /// `analysis.assets_verified == false` and an explicit `unverified_reason`).
    pub evidence_status: String,
    /// Machine-readable reason when `evidence_status == "unverified"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unverified_reason: Option<String>,
    pub unsigned_txid: String,
    /// Descriptor-confirmed wallet-owned output indices across receive and change scripts.
    pub owned_output_indices: Vec<usize>,
    /// Whether the PSBT spends at least one non-wallet (foreign) input.
    pub has_foreign_inputs: bool,
    /// Whether every foreign inscription's full postage interval was preserved.
    pub foreign_postage_preserved: bool,
    /// Full Shield analysis produced by the shared asset-analysis engine.
    pub analysis: AnalysisResult,
}

struct InspectionContext {
    identity: String,
    account: u64,
    chain: u64,
    assets: u64,
    observed_chain: Option<u64>,
    observed_assets: Option<u64>,
    height: u32,
    tip_hash: bitcoin::BlockHash,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    wallet_fresh: bool,
}

/// Opaque read-only capture for [`ZincWallet::capture_psbt_inspection`].
///
/// Intentionally has no public constructor or serde decoder so callers cannot
/// forge verified inspection results.
pub struct PsbtInspectionCapture {
    context: InspectionContext,
    raw_psbt_base64: String,
    psbt: Psbt,
    foreign: BTreeMap<OutPoint, TxOut>,
    has_mint: bool,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    network: bitcoin::Network,
}

/// Opaque resolved inspection payload produced only by [`PsbtInspectionCapture::resolve`]
/// or [`PsbtInspectionCapture::resolve_local`].
pub struct ResolvedPsbtInspection {
    capture: PsbtInspectionCapture,
    unverified_reason: Option<String>,
    confirmations: BTreeMap<Txid, InputConfirmationStatus>,
    unconfirmed: Option<UnconfirmedEvidence>,
    foreign_transactions: BTreeMap<Txid, Transaction>,
    foreign_assets: ResolvedAssets,
    observed_at: u64,
}

fn inspection_context_current(wallet: &ZincWallet, context: &InspectionContext) -> bool {
    !wallet.is_syncing
        && context.identity == identity(wallet)
        && context.account == wallet.account_generation()
        && context.chain == wallet.chain_state_generation()
        && context.assets == wallet.asset_data_generation()
        && context.observed_chain == wallet.chain_observed_at_unix
        && context.observed_assets == wallet.ordinals_observed_at_unix
        && context.height == wallet.chain_tip_height()
        && context.tip_hash == wallet.vault_wallet.local_chain().tip().hash()
}

impl PsbtInspectionCapture {
    /// Returns `true` when Esplora/Ord network resolution is required (foreign inputs or a Rune mint).
    #[must_use]
    pub fn requires_network(&self) -> bool {
        !self.foreign.is_empty() || self.has_mint
    }

    /// Returns `true` when at least one PSBT input is not owned by this wallet.
    #[must_use]
    pub fn has_foreign_inputs(&self) -> bool {
        !self.foreign.is_empty()
    }

    /// Complete a local-only inspection when no foreign inputs and no Rune mint are present.
    ///
    /// Fails closed with `"inspection.network_required"` if foreign inputs or a Rune mint
    /// are present, ensuring callers cannot bypass foreign resolution offline.
    pub fn resolve_local(self) -> Result<ResolvedPsbtInspection, String> {
        if self.requires_network() {
            return Err("inspection.network_required".into());
        }
        Ok(ResolvedPsbtInspection {
            capture: self,
            unverified_reason: None,
            confirmations: BTreeMap::new(),
            unconfirmed: None,
            foreign_transactions: BTreeMap::new(),
            foreign_assets: ResolvedAssets::default(),
            observed_at: wasm_now_secs(),
        })
    }

    /// Resolve configured Esplora + Ord foreign evidence outside the wallet lock.
    ///
    /// Makes zero network calls when `!self.requires_network()`.
    #[cfg(feature = "network")]
    pub async fn resolve(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedPsbtInspection, String> {
        if !self.requires_network() {
            return self.resolve_local();
        }
        if !self.context.wallet_fresh {
            return Err("inspection.wallet_state_stale".into());
        }
        use esplora_client::Sleeper;
        match futures_util::future::select(
            Box::pin(self.resolve_inner(ord, esplora_url)),
            Box::pin(crate::builder::SyncSleeper::sleep(
                std::time::Duration::from_secs(120),
            )),
        )
        .await
        {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err("inspection.stale".into()),
        }
    }

    #[cfg(feature = "network")]
    async fn resolve_inner(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedPsbtInspection, String> {
        let empty_exempt = BTreeSet::new();
        let res = super::purchase::resolve_foreign_network_evidence(
            &self.psbt,
            &self.foreign,
            &empty_exempt,
            None,
            true,
            &[],
            self.context.height,
            self.context.tip_hash,
            self.network,
            ord,
            esplora_url,
        )
        .await
        .map_err(|error| format!("inspection.{}", error.code))?;

        let unverified_reason = if res.limited {
            Some("parent_unavailable".to_string())
        } else {
            None
        };
        Ok(ResolvedPsbtInspection {
            capture: self,
            unverified_reason,
            confirmations: res.confirmations,
            unconfirmed: res.unconfirmed,
            foreign_transactions: res.foreign_transactions,
            foreign_assets: res.foreign_assets,
            observed_at: res.observed_at,
        })
    }
}

impl ZincWallet {
    /// Capture a strictly read-only PSBT inspection across any wallet mode
    /// (Seed, Watch xpub, `WatchAddress`, or Hardware) and any PSBT state
    /// (unsigned, partially signed, or fully finalized).
    ///
    /// Takes `&self`: never mutates wallet state, `classified_outpoints`, or
    /// signing review bindings, and cannot authorize any signing operation.
    pub fn capture_psbt_inspection(
        &self,
        psbt_base64: &str,
    ) -> Result<PsbtInspectionCapture, String> {
        let trimmed = psbt_base64.trim();
        let bytes = STANDARD
            .decode(trimmed)
            .map_err(|_| "inspection.invalid_request")?;
        let mut psbt = Psbt::deserialize(&bytes).map_err(|_| "inspection.invalid_request")?;
        if psbt.unsigned_tx.input.is_empty() || psbt.unsigned_tx.output.is_empty() {
            return Err("inspection.invalid_request".into());
        }
        self.enrich_and_validate_prevouts(&mut psbt)
            .map_err(|_| "inspection.missing_prevout")?;

        let mut foreign = BTreeMap::new();
        for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "inspection.missing_prevout")?;
            if !self.owns_output_script(&prevout.script_pubkey)
                && foreign
                    .insert(input.previous_output, prevout.clone())
                    .is_some()
            {
                return Err("inspection.duplicate_input".into());
            }
        }
        if foreign.len() > MAX_FOREIGN_INPUTS {
            return Err("inspection.resource_limit".into());
        }
        let has_mint = ordinals::Runestone::decipher(&psbt.unsigned_tx)
            .and_then(|a| a.mint())
            .is_some();

        Ok(PsbtInspectionCapture {
            context: InspectionContext {
                identity: identity(self),
                account: self.account_generation(),
                chain: self.chain_state_generation(),
                assets: self.asset_data_generation(),
                observed_chain: self.chain_observed_at_unix,
                observed_assets: self.ordinals_observed_at_unix,
                height: self.chain_tip_height(),
                tip_hash: self.vault_wallet.local_chain().tip().hash(),
                wallet_fresh: fresh(self),
            },
            raw_psbt_base64: trimmed.to_string(),
            psbt,
            foreign,
            has_mint,
            network: self.network(),
        })
    }

    /// Apply a resolved read-only PSBT inspection against `&self`.
    ///
    /// Shares the exact authenticated asset-analysis and postage checks with signing
    /// reviews while taking `&self` so it can never grant signing authority or modify
    /// wallet spendability or classification.
    pub fn apply_psbt_inspection(
        &self,
        resolved: ResolvedPsbtInspection,
    ) -> Result<PsbtInspectionV1, String> {
        let capture = &resolved.capture;
        if !inspection_context_current(self, &capture.context)
            || !review_evidence_is_fresh(resolved.observed_at, wasm_now_secs())
        {
            return Err("inspection.stale".into());
        }

        let has_foreign_inputs = !capture.foreign.is_empty();
        let owned_output_indices: Vec<usize> = capture
            .psbt
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .filter_map(|(idx, output)| {
                self.owns_output_script(&output.script_pubkey)
                    .then_some(idx)
            })
            .collect();
        let unsigned_txid = capture.psbt.unsigned_tx.compute_txid().to_string();

        // Fail closed on unverified foreign evidence (e.g. unbroadcast parent_unavailable):
        // suppress unverifiable fee and asset claims so callers never treat it as safe.
        if let Some(reason) = resolved.unverified_reason {
            let mut analysis = self.run_shared_foreign_asset_analysis(
                &capture.psbt,
                &capture.raw_psbt_base64,
                &ResolvedAssets::default(),
                &resolved.confirmations,
                &BTreeMap::new(),
                false,
            )?;
            analysis.assets_verified = false;
            analysis.sat_flow_reliable = false;
            if analysis.warning_level != WarningLevel::Danger {
                analysis.warning_level = WarningLevel::Warn;
            }
            analysis.fee_sats = 0;
            analysis.fee_rate_sat_vb = None;
            analysis.new_inscriptions.clear();
            analysis.inscriptions_burned.clear();
            analysis.inscription_destinations.clear();
            analysis.rare_sats_burned.clear();
            analysis.rune_actions = None;
            analysis.warnings.push(format!(
                "Foreign input asset verification is incomplete ({reason})."
            ));
            return Ok(PsbtInspectionV1 {
                version: 1,
                evidence_status: "unverified".to_string(),
                unverified_reason: Some(reason),
                unsigned_txid,
                owned_output_indices,
                has_foreign_inputs,
                foreign_postage_preserved: false,
                analysis,
            });
        }

        if has_foreign_inputs {
            Self::validate_resolved_foreign_assets(
                &capture.foreign,
                &resolved.foreign_transactions,
                &resolved.foreign_assets,
            )
            .map_err(|code| format!("inspection.{code}"))?;
        }

        let mut psbt = capture.psbt.clone();
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            let txid = psbt.unsigned_tx.input[index].previous_output.txid;
            if input.non_witness_utxo.is_none() {
                input.non_witness_utxo = resolved.foreign_transactions.get(&txid).cloned();
            }
        }

        let wallet_verified = self.asset_state_is_current();
        let mut analysis = self.run_shared_foreign_asset_analysis(
            &psbt,
            &capture.raw_psbt_base64,
            &resolved.foreign_assets,
            &resolved.confirmations,
            &BTreeMap::new(),
            wallet_verified,
        )?;

        let mut unverified_reason = if wallet_verified {
            None
        } else {
            Some("wallet_state_unverified".to_string())
        };

        // If foreign inputs relied on unconfirmed mempool ancestry, run the same
        // conservative asset-preservation and root checks (read-only, without Seed gate).
        if let Some(evidence) = resolved.unconfirmed.as_ref() {
            if let Err(reason) = self.validate_unconfirmed_inspection_delivery(
                evidence,
                &resolved.foreign_assets,
                &psbt,
                &mut analysis,
            ) {
                analysis.assets_verified = false;
                if analysis.warning_level != WarningLevel::Danger {
                    analysis.warning_level = WarningLevel::Warn;
                }
                analysis.warnings.push(format!(
                    "Unconfirmed foreign input delivery could not be verified ({reason})."
                ));
                unverified_reason = Some(reason.to_string());
            }
        }

        // Run the exact same foreign inscription postage-preservation check as signing review.
        let mut foreign_postage_preserved = true;
        if has_foreign_inputs && !resolved.foreign_assets.inscriptions.is_empty() {
            if let Err(code) =
                self.check_foreign_inscription_postage(&psbt, &resolved.foreign_assets, &analysis)
            {
                foreign_postage_preserved = false;
                analysis.warning_level = WarningLevel::Danger;
                analysis.warnings.push(format!(
                    "Foreign inscription postage is not preserved ({code})."
                ));
            }
        }

        let evidence_status = if unverified_reason.is_some() || !analysis.assets_verified {
            analysis.assets_verified = false;
            "unverified".to_string()
        } else {
            "verified".to_string()
        };

        Ok(PsbtInspectionV1 {
            version: 1,
            evidence_status,
            unverified_reason,
            unsigned_txid,
            owned_output_indices,
            has_foreign_inputs,
            foreign_postage_preserved,
            analysis,
        })
    }

    fn validate_unconfirmed_inspection_delivery(
        &self,
        evidence: &UnconfirmedEvidence,
        assets: &ResolvedAssets,
        psbt: &Psbt,
        analysis: &mut AnalysisResult,
    ) -> Result<(), &'static str> {
        if evidence
            .root_outpoints
            .iter()
            .any(|(_, script)| self.owns_output_script(script))
        {
            return Err("unconfirmed_foreign_wallet_root");
        }
        if assets.inscriptions.len() > 128 {
            return Err("parent_resource_limit");
        }
        if assets.inscriptions.is_empty() && assets.outpoint_runes.is_empty() {
            return Err("asset_identity_unverified");
        }
        let total_rare_sats: usize = assets
            .rare_sat_outpoints
            .values()
            .try_fold(0usize, |sum, summary| sum.checked_add(summary.sats.len()))
            .ok_or("parent_resource_limit")?;
        if total_rare_sats > 128 {
            return Err("parent_resource_limit");
        }
        if !analysis.rare_sats_burned.is_empty() {
            return Err("unsupported_request");
        }
        if let Some(actions) = analysis.rune_actions.as_ref() {
            if actions.is_cenotaph
                || !actions.burned.is_empty()
                || actions.etching.is_some()
                || actions.mint.is_some()
                || actions.mint_amount_unknown
            {
                return Err("unsupported_request");
            }
        }
        let mut delivered_runes = Vec::new();
        if !assets.outpoint_runes.is_empty() {
            for input in &psbt.unsigned_tx.input {
                if self.outpoint_runes.contains_key(&input.previous_output) {
                    return Err("unsupported_request");
                }
            }
            let mut totals: BTreeMap<String, u128> = BTreeMap::new();
            for held in assets.outpoint_runes.values() {
                for (id, amount) in held {
                    let entry = totals.entry(id.clone()).or_insert(0);
                    *entry = entry.checked_add(*amount).ok_or("unsupported_request")?;
                }
            }
            for (rune_id, amount) in totals {
                let info = assets.rune_infos.get(&rune_id);
                delivered_runes.push(crate::ordinals::runes::RuneAmount {
                    rune_id,
                    amount: amount.to_string(),
                    name: info.map(|i| i.spaced_rune.clone()),
                    divisibility: info.map(|i| i.divisibility),
                    symbol: info.and_then(|i| i.symbol.clone()),
                });
            }
        }
        let mut inscription_ids: Vec<String> =
            assets.inscriptions.iter().map(|i| i.id.clone()).collect();
        inscription_ids.sort();
        inscription_ids.dedup();
        let delivery = crate::review_facts::UnconfirmedDeliveryV1 {
            version: 1,
            ancestor_txids: evidence.ancestors.clone(),
            inscription_ids,
            runes: delivered_runes,
            incomplete_output_classification: true,
        };
        delivery.validate().map_err(|_| "evidence_inconsistent")?;
        analysis.unconfirmed_delivery = Some(delivery);
        analysis.assets_verified = false;
        Ok(())
    }
}

#[cfg(all(test, feature = "network"))]
mod tests {
    use crate::builder::{WalletBuilder, ZincWallet};
    use crate::ordinals::shield::WarningLevel;
    use crate::ordinals::OrdClient;
    use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
    use crate::review_facts::FindingCode;
    use crate::{AddressScheme, SignOptions, ZincMnemonic};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::key::{Keypair, Secp256k1, TapTweak};
    use bitcoin::psbt::{Psbt, PsbtSighashType};
    use bitcoin::secp256k1::{Message, SecretKey};
    use bitcoin::sighash::{Prevouts, SighashCache};
    use bitcoin::{
        Address, Amount, Network, OutPoint, ScriptBuf, TapSighashType, Transaction, TxIn, TxOut,
        Txid, Witness, XOnlyPublicKey,
    };
    use mockito::Server;
    use serde_json::json;
    use std::str::FromStr;

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const BLOCK_HEIGHT: u32 = 1;
    const BLOCK_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000101";
    const GENESIS_HASH: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
    const BLOCK_TIME: u64 = 1_700_000_100;

    fn seed_wallet() -> ZincWallet {
        let mnemonic = ZincMnemonic::parse(MNEMONIC).expect("mnemonic");
        WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .with_scheme(AddressScheme::Dual)
            .build()
            .expect("seed wallet")
    }

    fn watch_wallet(seed: &ZincWallet) -> ZincWallet {
        let keys = seed.public_account_keys().expect("public account keys");
        assert_eq!(keys.len(), 2);
        WalletBuilder::from_watch_only(Network::Regtest)
            .with_scheme(AddressScheme::Dual)
            .with_taproot_xpub(&keys[0].xpub.to_string())
            .expect("taproot xpub")
            .with_payment_xpub(&keys[1].xpub.to_string())
            .expect("payment xpub")
            .build()
            .expect("watch wallet")
    }

    fn p2tr_keypair(seed_byte: u8) -> (Keypair, Address) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed_byte; 32]).expect("sk");
        let kp = Keypair::from_secret_key(&secp, &sk);
        let (xonly, _) = XOnlyPublicKey::from_keypair(&kp);
        let addr = Address::p2tr(&secp, xonly, None, Network::Regtest);
        (kp, addr)
    }

    fn sign_p2tr_0x83(
        kp: &Keypair,
        tx: &Transaction,
        input_idx: usize,
        prevouts: &[TxOut],
    ) -> bitcoin::taproot::Signature {
        let secp = Secp256k1::new();
        let tweaked = kp.tap_tweak(&secp, None);
        let mut cache = SighashCache::new(tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(
                input_idx,
                &Prevouts::All(prevouts),
                TapSighashType::SinglePlusAnyoneCanPay,
            )
            .expect("sighash");
        let msg = Message::from_digest_slice(sighash.as_byte_array()).expect("msg");
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &tweaked.to_keypair());
        bitcoin::taproot::Signature {
            signature: sig,
            sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
        }
    }

    fn tx_json(tx: &Transaction) -> serde_json::Value {
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|i| {
                json!({
                    "txid": i.previous_output.txid.to_string(),
                    "vout": i.previous_output.vout,
                    "prevout": {
                        "scriptpubkey": "00140000000000000000000000000000000000000000",
                        "scriptpubkey_asm": "",
                        "scriptpubkey_type": "v0_p2wpkh",
                        "value": 2_000_000
                    },
                    "scriptsig": "",
                    "scriptsig_asm": "",
                    "witness": [],
                    "is_coinbase": false,
                    "sequence": i.sequence.to_consensus_u32()
                })
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .map(|o| {
                json!({
                    "scriptpubkey": hex::encode(o.script_pubkey.as_bytes()),
                    "scriptpubkey_asm": "",
                    "scriptpubkey_type": if o.script_pubkey.is_p2tr() { "v1_p2tr" } else { "v0_p2wpkh" },
                    "value": o.value.to_sat()
                })
            })
            .collect();
        json!({
            "txid": tx.compute_txid().to_string(),
            "version": tx.version.0,
            "locktime": tx.lock_time.to_consensus_u32(),
            "vin": vin,
            "vout": vout,
            "size": bitcoin::consensus::encode::serialize(tx).len(),
            "weight": tx.weight().to_wu(),
            "fee": 500,
            "status": {
                "confirmed": true,
                "block_height": BLOCK_HEIGHT,
                "block_hash": BLOCK_HASH,
                "block_time": BLOCK_TIME
            }
        })
    }

    async fn setup_servers(
        buyer_tx: &Transaction,
        seller_tx: Option<&Transaction>,
        seller_addr: &Address,
        seller_runes: serde_json::Value,
        seller_inscriptions: serde_json::Value,
        buyer_addr: &Address,
    ) -> (mockito::ServerGuard, mockito::ServerGuard) {
        let mut esplora = Server::new_async().await;
        let mut ord = Server::new_async().await;

        let _ = esplora
            .mock("GET", "/blocks/tip/hash")
            .with_status(200)
            .with_body(BLOCK_HASH)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", "/blocks/tip/height")
            .with_status(200)
            .with_body(BLOCK_HEIGHT.to_string())
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", "/block-height/0")
            .with_status(200)
            .with_body(GENESIS_HASH)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", format!("/block-height/{BLOCK_HEIGHT}").as_str())
            .with_status(200)
            .with_body(BLOCK_HASH)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", format!("/block/{BLOCK_HASH}/status").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"in_best_chain":true,"height":{BLOCK_HEIGHT},"next_best":null}}"#
            ))
            .expect_at_least(0)
            .create_async()
            .await;
        let blocks = json!([{
            "id": BLOCK_HASH,
            "height": BLOCK_HEIGHT,
            "version": 1,
            "timestamp": BLOCK_TIME,
            "tx_count": 2,
            "size": 200,
            "weight": 800,
            "merkle_root": "0000000000000000000000000000000000000000000000000000000000000000",
            "previousblockhash": GENESIS_HASH,
            "mediantime": BLOCK_TIME,
            "nonce": 0,
            "bits": 0,
            "difficulty": 1
        }])
        .to_string();
        let _ = esplora
            .mock("GET", "/blocks")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks.clone())
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", format!("/blocks/{BLOCK_HEIGHT}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks)
            .expect_at_least(0)
            .create_async()
            .await;

        // Register generic fallback mocks FIRST (mockito matches later specific mocks first
        // when earlier mocks use expect_at_least(0)).
        let _ = esplora
            .mock("GET", mockito::Matcher::Regex(r"^/scripthash/[^/]+$".into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"chain_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0},"mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}}"#)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/scripthash/[^/]+/utxo$".into()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/tx/[^/]+/outspend/\d+$".into()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"spent":false}"#)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", mockito::Matcher::Regex(r"^/tx/[^/]+/raw$".into()))
            .with_status(404)
            .with_body("Transaction not found")
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", mockito::Matcher::Regex(r"^/tx/[^/]+/status$".into()))
            .with_status(404)
            .with_body("Transaction not found")
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"[[{"spent":false}]]"#)
            .expect_at_least(0)
            .create_async()
            .await;

        let mut all_txs = vec![buyer_tx];
        if let Some(stx) = seller_tx {
            all_txs.push(stx);
        }
        for tx in &all_txs {
            let tid = tx.compute_txid().to_string();
            let raw = bitcoin::consensus::encode::serialize(tx);
            let tj = tx_json(tx).to_string();
            let _ = esplora
                .mock("GET", format!("/tx/{tid}").as_str())
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(tj)
                .expect_at_least(0)
                .create_async()
                .await;
            let _ = esplora
                .mock("GET", format!("/tx/{tid}/raw").as_str())
                .with_status(200)
                .with_body(raw)
                .expect_at_least(0)
                .create_async()
                .await;
            let _ = esplora
                .mock("GET", format!("/tx/{tid}/status").as_str())
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    json!({
                        "confirmed": true,
                        "block_height": BLOCK_HEIGHT,
                        "block_hash": BLOCK_HASH,
                        "block_time": BLOCK_TIME
                    })
                    .to_string(),
                )
                .expect_at_least(0)
                .create_async()
                .await;
            let _ = esplora
                .mock("GET", format!("/tx/{tid}/outspends").as_str())
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"[{"spent":false}]"#)
                .expect_at_least(0)
                .create_async()
                .await;
            let _ = esplora
                .mock("GET", format!("/tx/{tid}/outspend/0").as_str())
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"spent":false}"#)
                .expect_at_least(0)
                .create_async()
                .await;
        }

        let pay_sh = sha256::Hash::hash(buyer_addr.script_pubkey().as_bytes()).to_string();
        let buyer_tid = buyer_tx.compute_txid().to_string();
        let buyer_val = buyer_tx.output[0].value.to_sat();
        let _ = esplora
            .mock("GET", format!("/scripthash/{pay_sh}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "chain_stats": {
                        "funded_txo_count": 1,
                        "funded_txo_sum": buyer_val,
                        "spent_txo_count": 0,
                        "spent_txo_sum": 0,
                        "tx_count": 1
                    },
                    "mempool_stats": {
                        "funded_txo_count": 0,
                        "funded_txo_sum": 0,
                        "spent_txo_count": 0,
                        "spent_txo_sum": 0,
                        "tx_count": 0
                    }
                })
                .to_string(),
            )
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", format!("/scripthash/{pay_sh}/utxo").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([{
                    "txid": buyer_tid,
                    "vout": 0,
                    "status": {
                        "confirmed": true,
                        "block_height": BLOCK_HEIGHT,
                        "block_hash": BLOCK_HASH,
                        "block_time": BLOCK_TIME
                    },
                    "value": buyer_val
                }])
                .to_string(),
            )
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = esplora
            .mock("GET", format!("/scripthash/{pay_sh}/txs/chain").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!([tx_json(buyer_tx)]).to_string())
            .expect_at_least(0)
            .create_async()
            .await;

        let _ = ord
            .mock("GET", "/blockheight")
            .with_status(200)
            .with_body(BLOCK_HEIGHT.to_string())
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = ord
            .mock("GET", "/blockhash")
            .with_status(200)
            .with_body(BLOCK_HASH)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = ord
            .mock("GET", format!("/blockhash/{BLOCK_HEIGHT}").as_str())
            .with_status(200)
            .with_body(BLOCK_HASH)
            .expect_at_least(0)
            .create_async()
            .await;
        let _ = ord
            .mock("GET", "/rune/TESTRUNE")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "id": "1:1",
                    "entry": {
                        "spaced_rune": "TESTRUNE",
                        "divisibility": 0,
                        "symbol": "R"
                    },
                    "mintable": false
                })
                .to_string(),
            )
            .expect_at_least(0)
            .create_async()
            .await;

        let buyer_outpoint = format!("{buyer_tid}:0");
        let buyer_out_val = json!({
            "address": buyer_addr.to_string(),
            "indexed": true,
            "inscriptions": [],
            "outpoint": buyer_outpoint,
            "runes": {},
            "sat_ranges": [[10_000_000_001u64, 10_000_000_001u64 + buyer_val]],
            "spent": false,
            "transaction": buyer_tid,
            "value": buyer_val
        });
        let _ = ord
            .mock("POST", "/outputs")
            .match_body(mockito::Matcher::Exact(json!([buyer_outpoint]).to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!([buyer_out_val]).to_string())
            .expect_at_least(0)
            .create_async()
            .await;

        if let Some(stx) = seller_tx {
            let stid = stx.compute_txid().to_string();
            let sop = format!("{stid}:0");
            let sval = stx.output[0].value.to_sat();
            let seller_out_val = json!({
                "address": seller_addr.to_string(),
                "indexed": true,
                "inscriptions": seller_inscriptions,
                "outpoint": sop,
                "runes": seller_runes,
                "sat_ranges": [[20_000_000_001u64, 20_000_000_001u64 + sval]],
                "spent": false,
                "transaction": stid,
                "value": sval
            });
            let _ = ord
                .mock("POST", "/outputs")
                .match_body(mockito::Matcher::Exact(json!([sop]).to_string()))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(json!([seller_out_val]).to_string())
                .expect_at_least(0)
                .create_async()
                .await;
            if let Some(arr) = seller_inscriptions.as_array() {
                for id_val in arr {
                    if let Some(id_str) = id_val.as_str() {
                        let _ = ord
                            .mock("GET", format!("/inscription/{id_str}").as_str())
                            .with_status(200)
                            .with_header("content-type", "application/json")
                            .with_body(
                                json!({
                                    "id": id_str,
                                    "number": 1,
                                    "address": seller_addr.to_string(),
                                    "satpoint": format!("{sop}:0"),
                                    "value": sval,
                                    "content_type": "text/plain"
                                })
                                .to_string(),
                            )
                            .expect_at_least(0)
                            .create_async()
                            .await;
                    }
                }
            }
            let _ = ord
                .mock("POST", "/inscriptions")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    if seller_inscriptions
                        .as_array()
                        .is_some_and(|arr| !arr.is_empty())
                    {
                        json!([{
                            "id": seller_inscriptions[0],
                            "number": 1,
                            "address": seller_addr.to_string(),
                            "satpoint": format!("{sop}:0"),
                            "value": sval
                        }])
                        .to_string()
                    } else {
                        "[]".to_string()
                    },
                )
                .expect_at_least(0)
                .create_async()
                .await;
        } else {
            let _ = ord
                .mock("POST", "/inscriptions")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body("[]")
                .expect_at_least(0)
                .create_async()
                .await;
        }

        (esplora, ord)
    }

    async fn sync_wallet(wallet: &mut ZincWallet, esplora_url: &str, ord_url: &str) {
        wallet.sync(esplora_url).await.expect("wallet sync");
        let ord_client = OrdClient::new(ord_url.to_string());
        let holdings = ord_client
            .reconcile_chain_holdings(wallet.ord_chain_context())
            .await
            .expect("ord reconcile");
        wallet
            .apply_reconciled_ord_holdings(holdings)
            .expect("apply ord");
    }

    #[tokio::test]
    async fn inspection_matches_generic_review_works_on_finalized_and_watch_only_and_never_authorizes_signing(
    ) {
        let mut wallet = seed_wallet();
        let mut watcher = watch_wallet(&wallet);
        let payment_addr = wallet.peek_payment_address(0).expect("pay0");
        let taproot_addr = wallet.peek_taproot_address(0);
        let (seller_kp, seller_addr) = p2tr_keypair(0x21);
        let (_, attacker_addr) = p2tr_keypair(0x22);

        let buyer_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "1111111111111111111111111111111111111111111111111111111111111111",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(500_000),
                script_pubkey: payment_addr.script_pubkey(),
            }],
        };
        let seller_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "2222222222222222222222222222222222222222222222222222222222222222",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(546),
                script_pubkey: seller_addr.script_pubkey(),
            }],
        };

        let (esplora, ord) = setup_servers(
            &buyer_tx,
            Some(&seller_tx),
            &seller_addr,
            json!({"TESTRUNE": {"amount": 1000, "divisibility": 0, "symbol": "R"}}),
            json!([]),
            &payment_addr,
        )
        .await;
        let esplora_url = esplora.url();
        let ord_url = ord.url();
        let ord_client = OrdClient::new(ord_url.clone());

        sync_wallet(&mut wallet, &esplora_url, &ord_url).await;
        sync_wallet(&mut watcher, &esplora_url, &ord_url).await;

        // Build no-Runestone purchase where output 0 is ATTACKER (RuneDefaultExternal -> Danger).
        let build_no_runestone_psbt = |out0_spk: ScriptBuf| {
            let unsigned = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![
                    TxIn {
                        previous_output: OutPoint::new(buyer_tx.compute_txid(), 0),
                        ..Default::default()
                    },
                    TxIn {
                        previous_output: OutPoint::new(seller_tx.compute_txid(), 0),
                        ..Default::default()
                    },
                ],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: out0_spk,
                    },
                    TxOut {
                        value: Amount::from_sat(100_000),
                        script_pubkey: seller_addr.script_pubkey(),
                    },
                    TxOut {
                        value: Amount::from_sat(399_000),
                        script_pubkey: payment_addr.script_pubkey(),
                    },
                ],
            };
            let seller_sig = sign_p2tr_0x83(
                &seller_kp,
                &unsigned,
                1,
                &[buyer_tx.output[0].clone(), seller_tx.output[0].clone()],
            );
            let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
            psbt.inputs[0].non_witness_utxo = Some(buyer_tx.clone());
            psbt.inputs[0].witness_utxo = Some(buyer_tx.output[0].clone());
            psbt.inputs[1].non_witness_utxo = Some(seller_tx.clone());
            psbt.inputs[1].witness_utxo = Some(seller_tx.output[0].clone());
            psbt.inputs[1].sighash_type = Some(PsbtSighashType::from(
                TapSighashType::SinglePlusAnyoneCanPay,
            ));
            psbt.inputs[1].tap_key_sig = Some(seller_sig);
            (psbt, seller_sig)
        };

        // 1. Malicious purchase (output 0 -> attacker): inspection & generic review agree on Danger + RuneDefaultExternal.
        let (bad_psbt, _) = build_no_runestone_psbt(attacker_addr.script_pubkey());
        let bad_b64 = B64.encode(bad_psbt.serialize());

        let cap = wallet
            .capture_psbt_inspection(&bad_b64)
            .expect("capture inspection");
        assert!(cap.requires_network());
        assert!(cap.has_foreign_inputs());
        let resolved = cap
            .resolve(&ord_client, &esplora_url)
            .await
            .expect("resolve");
        let inspected = wallet
            .apply_psbt_inspection(resolved)
            .expect("apply inspection");
        assert_eq!(inspected.evidence_status, "verified");
        assert!(inspected.unverified_reason.is_none());
        assert_eq!(inspected.analysis.warning_level, WarningLevel::Danger);
        assert!(inspected
            .analysis
            .findings
            .iter()
            .any(|f| matches!(f.code, FindingCode::RuneDefaultExternal)));

        // Watch-only wallet gets identical verified findings and remains incapable of signing!
        let watch_cap = watcher
            .capture_psbt_inspection(&bad_b64)
            .expect("watch capture");
        let watch_res = watch_cap
            .resolve(&ord_client, &esplora_url)
            .await
            .expect("watch resolve");
        let watch_inspected = watcher
            .apply_psbt_inspection(watch_res)
            .expect("watch apply");
        assert_eq!(watch_inspected.evidence_status, "verified");
        assert_eq!(watch_inspected.analysis.warning_level, WarningLevel::Danger);
        assert!(watch_inspected
            .analysis
            .findings
            .iter()
            .any(|f| matches!(f.code, FindingCode::RuneDefaultExternal)));
        assert!(watcher.sign_psbt(&bad_b64, None).is_err());

        // 2. STRICT SEPARATION: inspection MUST NOT authorize batch signing!
        let (good_psbt, seller_sig) = build_no_runestone_psbt(taproot_addr.script_pubkey());
        let good_b64 = B64.encode(good_psbt.serialize());
        let good_cap = wallet
            .capture_psbt_inspection(&good_b64)
            .expect("capture good");
        let good_res = good_cap
            .resolve(&ord_client, &esplora_url)
            .await
            .expect("resolve good");
        let good_inspected = wallet.apply_psbt_inspection(good_res).expect("apply good");
        assert_eq!(good_inspected.evidence_status, "verified");
        assert_eq!(good_inspected.owned_output_indices, vec![0, 2]);
        assert!(good_inspected
            .analysis
            .findings
            .iter()
            .any(|f| matches!(f.code, FindingCode::RuneDefaultTransfer)));
        assert!(!good_inspected
            .analysis
            .findings
            .iter()
            .any(|f| matches!(f.code, FindingCode::RuneDefaultExternal)));

        let batch_req = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![PsbtSigningEntryV1 {
                id: "buy".to_string(),
                psbt: good_b64.clone(),
                encoding: "base64".to_string(),
                options: SignOptions {
                    sign_inputs: Some(vec![0]),
                    signing_addresses: None,
                    sighash: None,
                    finalize: false,
                },
                operations: None,
                caption: None,
                purchase: None,
                sale: None,
                parent_evidence: None,
            }],
            review: None,
        };
        assert_eq!(
            wallet
                .preflight_psbt_batch_plan(&batch_req)
                .err()
                .as_deref(),
            Some("generic.review_required"),
            "read-only inspection must NEVER satisfy batch signing review requirement"
        );

        // 3. Finalized marketplace PSBT: capture_psbt_inspection succeeds where generic review requires signing inputs!
        let mut finalized_psbt = good_psbt.clone();
        let signed_buyer_b64 = wallet
            .sign_psbt(
                &good_b64,
                Some(SignOptions {
                    sign_inputs: Some(vec![0]),
                    signing_addresses: None,
                    sighash: None,
                    finalize: true,
                }),
            )
            .expect("sign buyer input 0");
        let signed_buyer = Psbt::deserialize(&B64.decode(signed_buyer_b64).unwrap()).unwrap();
        finalized_psbt.inputs[0].final_script_witness =
            signed_buyer.inputs[0].final_script_witness.clone();
        finalized_psbt.inputs[1].final_script_witness =
            Some(Witness::from_slice(&[seller_sig.to_vec()]));
        finalized_psbt.inputs[1].tap_key_sig = None;
        let finalized_b64 = B64.encode(finalized_psbt.serialize());

        let fin_cap = wallet
            .capture_psbt_inspection(&finalized_b64)
            .expect("finalized PSBT must be inspectable");
        let fin_res = fin_cap
            .resolve(&ord_client, &esplora_url)
            .await
            .expect("resolve finalized");
        let fin_inspected = wallet
            .apply_psbt_inspection(fin_res)
            .expect("apply finalized");
        assert_eq!(fin_inspected.evidence_status, "verified");
        assert!(fin_inspected.analysis.assets_verified);
        assert!(fin_inspected.analysis.sat_flow_reliable);
        assert_eq!(fin_inspected.owned_output_indices, vec![0, 2]);
        assert!(fin_inspected.analysis.outputs[0]
            .runes
            .iter()
            .any(|r| r.rune_id == "1:1" && r.amount == "1000"));
    }

    #[tokio::test]
    async fn inspection_fails_closed_on_unbroadcast_foreign_parent_and_postage_split() {
        let mut wallet = seed_wallet();
        let payment_addr = wallet.peek_payment_address(0).expect("pay0");
        let taproot_addr = wallet.peek_taproot_address(0);
        let (seller_kp, seller_addr) = p2tr_keypair(0x31);

        let buyer_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "3333333333333333333333333333333333333333333333333333333333333333",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(500_000),
                script_pubkey: payment_addr.script_pubkey(),
            }],
        };

        // Case A: Unbroadcast foreign parent (not registered on Esplora -> parent_unavailable).
        let (esplora_missing, ord_missing) = setup_servers(
            &buyer_tx,
            None,
            &seller_addr,
            json!({}),
            json!([]),
            &payment_addr,
        )
        .await;
        sync_wallet(&mut wallet, &esplora_missing.url(), &ord_missing.url()).await;

        let unbroadcast_seller_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "4444444444444444444444444444444444444444444444444444444444444444",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(546),
                script_pubkey: seller_addr.script_pubkey(),
            }],
        };
        let tx_missing = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(buyer_tx.compute_txid(), 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(unbroadcast_seller_tx.compute_txid(), 0),
                    ..Default::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(499_500),
                script_pubkey: payment_addr.script_pubkey(),
            }],
        };
        let mut psbt_missing = Psbt::from_unsigned_tx(tx_missing).unwrap();
        psbt_missing.inputs[0].non_witness_utxo = Some(buyer_tx.clone());
        psbt_missing.inputs[0].witness_utxo = Some(buyer_tx.output[0].clone());
        psbt_missing.inputs[1].witness_utxo = Some(unbroadcast_seller_tx.output[0].clone());
        let missing_b64 = B64.encode(psbt_missing.serialize());

        let cap = wallet
            .capture_psbt_inspection(&missing_b64)
            .expect("capture missing");
        assert_eq!(
            cap.resolve_local().err().as_deref(),
            Some("inspection.network_required")
        );
        let cap2 = wallet
            .capture_psbt_inspection(&missing_b64)
            .expect("capture missing 2");
        let resolved = cap2
            .resolve(&OrdClient::new(ord_missing.url()), &esplora_missing.url())
            .await
            .expect("resolve returns unverified");
        let inspected = wallet
            .apply_psbt_inspection(resolved)
            .expect("apply unverified");
        assert_eq!(inspected.evidence_status, "unverified");
        assert_eq!(
            inspected.unverified_reason.as_deref(),
            Some("parent_unavailable")
        );
        assert!(!inspected.analysis.assets_verified);
        assert!(!inspected.analysis.sat_flow_reliable);
        assert_eq!(inspected.analysis.fee_sats, 0);
        assert!(inspected.analysis.fee_rate_sat_vb.is_none());

        // Case B: Foreign inscription postage split -> foreign_postage_preserved == false + Danger!
        let seller_insc_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "5555555555555555555555555555555555555555555555555555555555555555",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: seller_addr.script_pubkey(),
            }],
        };
        let insc_id = format!("{}i0", seller_insc_tx.compute_txid());
        let (esplora_insc, ord_insc) = setup_servers(
            &buyer_tx,
            Some(&seller_insc_tx),
            &seller_addr,
            json!({}),
            json!([insc_id]),
            &payment_addr,
        )
        .await;
        sync_wallet(&mut wallet, &esplora_insc.url(), &ord_insc.url()).await;

        // Input 0 = seller 10,000-sat inscription carrier; Output 0 = 546 sats (splits postage!).
        let tx_split = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(seller_insc_tx.compute_txid(), 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(buyer_tx.compute_txid(), 0),
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: taproot_addr.script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(508_000),
                    script_pubkey: payment_addr.script_pubkey(),
                },
            ],
        };
        let seller_sig = sign_p2tr_0x83(
            &seller_kp,
            &tx_split,
            0,
            &[seller_insc_tx.output[0].clone(), buyer_tx.output[0].clone()],
        );
        let mut psbt_split = Psbt::from_unsigned_tx(tx_split).unwrap();
        psbt_split.inputs[0].non_witness_utxo = Some(seller_insc_tx.clone());
        psbt_split.inputs[0].witness_utxo = Some(seller_insc_tx.output[0].clone());
        psbt_split.inputs[0].tap_key_sig = Some(seller_sig);
        psbt_split.inputs[1].non_witness_utxo = Some(buyer_tx.clone());
        psbt_split.inputs[1].witness_utxo = Some(buyer_tx.output[0].clone());

        let split_cap = wallet
            .capture_psbt_inspection(&B64.encode(psbt_split.serialize()))
            .expect("capture split");
        let split_res = split_cap
            .resolve(&OrdClient::new(ord_insc.url()), &esplora_insc.url())
            .await
            .expect("resolve split");
        let split_inspected = wallet
            .apply_psbt_inspection(split_res)
            .expect("apply split");
        assert!(!split_inspected.foreign_postage_preserved);
        assert_eq!(split_inspected.analysis.warning_level, WarningLevel::Danger);
    }

    #[tokio::test]
    async fn inspection_rejects_stale_context_and_never_mutates_classification_or_spendable_state()
    {
        let mut wallet = seed_wallet();
        let payment_addr = wallet.peek_payment_address(0).expect("pay0");
        let taproot_addr = wallet.peek_taproot_address(0);
        let (seller_kp, seller_addr) = p2tr_keypair(0x41);

        let buyer_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "6666666666666666666666666666666666666666666666666666666666666666",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(500_000),
                script_pubkey: payment_addr.script_pubkey(),
            }],
        };
        let seller_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(
                        "7777777777777777777777777777777777777777777777777777777777777777",
                    )
                    .unwrap(),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(546),
                script_pubkey: seller_addr.script_pubkey(),
            }],
        };

        let (esplora, ord) = setup_servers(
            &buyer_tx,
            Some(&seller_tx),
            &seller_addr,
            json!({"TESTRUNE": {"amount": 500, "divisibility": 0, "symbol": "R"}}),
            json!([]),
            &payment_addr,
        )
        .await;
        let esplora_url = esplora.url();
        let ord_url = ord.url();
        sync_wallet(&mut wallet, &esplora_url, &ord_url).await;

        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(buyer_tx.compute_txid(), 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(seller_tx.compute_txid(), 0),
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: taproot_addr.script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: seller_addr.script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(399_000),
                    script_pubkey: payment_addr.script_pubkey(),
                },
            ],
        };
        let seller_sig = sign_p2tr_0x83(
            &seller_kp,
            &tx,
            1,
            &[buyer_tx.output[0].clone(), seller_tx.output[0].clone()],
        );
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(buyer_tx.clone());
        psbt.inputs[0].witness_utxo = Some(buyer_tx.output[0].clone());
        psbt.inputs[1].non_witness_utxo = Some(seller_tx.clone());
        psbt.inputs[1].witness_utxo = Some(seller_tx.output[0].clone());
        psbt.inputs[1].tap_key_sig = Some(seller_sig);
        let psbt_b64 = B64.encode(psbt.serialize());

        let before_classified = wallet.classified_outpoints.clone();
        let before_balance = wallet.get_balance();
        let before_chain_gen = wallet.chain_state_generation();
        let before_asset_gen = wallet.asset_data_generation();
        let before_generic_reviews = wallet.generic_reviews.len();

        let cap = wallet.capture_psbt_inspection(&psbt_b64).expect("capture");
        let resolved = cap
            .resolve(&OrdClient::new(ord_url.clone()), &esplora_url)
            .await
            .expect("resolve");
        let inspected = wallet.apply_psbt_inspection(resolved).expect("apply");
        assert_eq!(inspected.evidence_status, "verified");

        // Inspection takes &self and MUST NOT mutate classification, spendability, or review authorizations.
        assert_eq!(wallet.classified_outpoints, before_classified);
        assert_eq!(wallet.get_balance(), before_balance);
        assert_eq!(wallet.chain_state_generation(), before_chain_gen);
        assert_eq!(wallet.asset_data_generation(), before_asset_gen);
        assert_eq!(wallet.generic_reviews.len(), before_generic_reviews);

        // Capture a second inspection, then advance wallet state before applying -> inspection.stale.
        let cap_stale = wallet
            .capture_psbt_inspection(&psbt_b64)
            .expect("capture stale");
        let resolved_stale = cap_stale
            .resolve(&OrdClient::new(ord_url.clone()), &esplora_url)
            .await
            .expect("resolve stale");
        sync_wallet(&mut wallet, &esplora_url, &ord_url).await;
        assert_eq!(
            wallet
                .apply_psbt_inspection(resolved_stale)
                .err()
                .as_deref(),
            Some("inspection.stale"),
            "inspection resolved against an older chain/asset generation must be rejected as stale"
        );
    }
}
