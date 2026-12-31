//! Exact-consideration sale authority. Only configured chain/indexer observations
//! can create a review; a site declaration or supplied parent never classifies an
//! outpoint. A review signs no transaction and cannot be deserialized by callers.
pub(crate) mod authorization;
mod conditional;
mod recovery;
pub use authorization::{
    AuthorizationReviewCapture, ResolvedAuthorizationReview, SignatureAuthorizationBatchV1,
    SignatureAuthorizationEntryV1,
};

#[cfg(feature = "network")]
use crate::builder::configured_esplora_client;
use crate::builder::{wasm_now_secs, ZincWallet};
use crate::ordinals::shield::{
    analyze_psbt_with_context, AnalysisResult, KnownRareSats, KnownRunes, ShieldContext,
};
use crate::ordinals::types::ResolvedAssets;
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_authority::{review_evidence_is_fresh, ReviewAuthority};
use crate::sale_script::SaleLeaf;
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{OutPoint, Psbt, ScriptBuf, TapLeafHash, TapSighashType, Transaction, TxOut, Txid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaleScriptOperationV1 {
    pub input_index: usize,
    pub public_key: String,
    pub leaf_hash: String,
    pub key_form: String,
    pub sighash: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalePayoutV1 {
    pub output_index: usize,
    pub amount_sats: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaleDeclarationV1 {
    pub action: String,
    pub inscription_ids: Vec<String>,
    pub miner_fee_sats: u64,
    pub max_cardinal_contribution_sats: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payout: Option<SalePayoutV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_entry_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_operations: Option<Vec<SaleScriptOperationV1>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<crate::sale_package::PackageDeclarationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer: Option<crate::generic_offer::OfferDeclarationV1>,
}
impl SaleDeclarationV1 {
    pub fn validate(&self) -> Result<(), String> {
        let offer_action = [
            "fund-offer",
            "accept-offer",
            "authorize-counter",
            "recover-funds",
        ]
        .contains(&self.action.as_str());
        if offer_action != self.offer.is_some() {
            return Err("offer.invalid_action".into());
        }
        if let Some(offer) = &self.offer {
            offer.validate()?;
        }
        if !self.inscription_ids.is_empty()
            || !["fund-offer", "recover-funds"].contains(&self.action.as_str())
        {
            crate::purchase::PurchaseDeclarationV1 {
                inscription_ids: self.inscription_ids.clone(),
                review_id: None,
            }
            .validate()
            .map_err(|_| "sale.invalid_asset_set")?;
        }
        if ![
            "sale",
            "authorize-sale",
            "move-into-sale-script",
            "recover-piece",
            "fund-offer",
            "accept-offer",
            "authorize-counter",
            "recover-funds",
        ]
        .contains(&self.action.as_str())
            || matches!(self.action.as_str(), "sale" | "authorize-sale") != self.payout.is_some()
            || self.miner_fee_sats > 2_100_000_000_000_000
            || self.max_cardinal_contribution_sats > 2_100_000_000_000_000
            || self.payout.as_ref().is_some_and(|p| {
                p.output_index >= 256 || p.amount_sats == 0 || p.amount_sats > 2_100_000_000_000_000
            })
            || self.parent_entry_id.as_ref().is_some_and(|id| {
                id.is_empty()
                    || id.len() > 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            })
        {
            return Err("sale.invalid_declaration".into());
        }
        if self.action == "authorize-sale"
            && (self.miner_fee_sats != 0
                || self.max_cardinal_contribution_sats != 0
                || self.offer.is_some())
        {
            return Err("sale.invalid_conditional_authorization".into());
        }
        if let Some(ops) = &self.script_operations {
            if ops.is_empty() || ops.len() > 256 {
                return Err("signing.invalid_operation_count".into());
            }
            let mut seen = BTreeSet::new();
            for op in ops {
                if op.input_index >= 256
                    || !["raw", "bip86"].contains(&op.key_form.as_str())
                    || op.public_key.len() != 64
                    || XOnlyPublicKey::from_str(&op.public_key).is_err()
                    || op.leaf_hash.len() != 64
                    || TapLeafHash::from_str(&op.leaf_hash).is_err()
                    || !op
                        .public_key
                        .bytes()
                        .chain(op.leaf_hash.bytes())
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    || ![0, 1, 3, 0x81, 0x83].contains(&op.sighash)
                    || !seen.insert((op.input_index, &op.public_key, &op.leaf_hash))
                    || op.derivation_path.as_ref().is_some_and(|p| {
                        p.len() > 128
                            || p.parse::<bitcoin::bip32::DerivationPath>().is_err()
                            || !p.starts_with("m/")
                    })
                {
                    return Err("signing.invalid_script_operation".into());
                }
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaleAssetV1 {
    pub id: String,
    pub source_outpoint: String,
    pub source_offset: u64,
    pub destination_vout: u32,
    pub destination_offset: u64,
    pub destination_address: String,
    pub source_postage_sats: u64,
    pub output_value_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_role: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaleScriptConditionsV1 {
    pub input_index: usize,
    pub leaf_hash: String,
    pub conditions: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaleActionSemanticsV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_sale: Option<conditional::ConditionalSaleV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_recovery: Option<recovery::ConditionalRecoveryV1>,
    pub version: u8,
    pub action: String,
    pub evidence_status: String,
    pub unsigned_txid: String,
    pub inscriptions: Vec<SaleAssetV1>,
    pub payout_address: Option<String>,
    pub payout_sats: u64,
    pub miner_fee_sats: u64,
    pub cardinal_contribution_sats: u64,
    pub max_cardinal_contribution_sats: u64,
    pub commitment_scope: String,
    pub outcome: String,
    pub parent_entry_id: Option<String>,
    pub mutually_exclusive_with: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_conditions: Vec<SaleScriptConditionsV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<crate::sale_package::PackageFactsV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<crate::generic_offer::OfferFactsV1>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaleEntryReviewV1 {
    pub id: String,
    pub analysis: AnalysisResult,
    pub action: SaleActionSemanticsV1,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaleBatchReviewV1 {
    pub version: u8,
    pub entries: Vec<SaleEntryReviewV1>,
}
#[derive(Clone)]
struct SaleContext {
    scope_policy: Option<(String, bool)>,
    authority: ReviewAuthority,
    state: String,
    chain_observed: Option<u64>,
    assets_observed: Option<u64>,
    height: u32,
}
pub struct SaleReviewCapture {
    context: SaleContext,
    request: PsbtBatchRequestV1,
    psbts: Vec<Psbt>,
    roots: BTreeMap<OutPoint, TxOut>,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    network: bitcoin::Network,
}
pub struct ResolvedSaleReview {
    capture: SaleReviewCapture,
    transactions: BTreeMap<Txid, Transaction>,
    assets: ResolvedAssets,
    observed_at: u64,
    sources_sha256: String,
    resolved_height: u32,
}
#[derive(Debug, Clone)]
pub(crate) struct ResolvedSaleKey {
    pub public_key: XOnlyPublicKey,
    pub purpose: u32,
    pub chain: u32,
    pub index: u32,
    pub key_form: String,
    pub path: String,
}
#[derive(Debug, Clone)]
pub(crate) struct PreparedSaleScript {
    pub input_index: usize,
    pub leaf: SaleLeaf,
    pub operations: Vec<(ResolvedSaleKey, TapSighashType)>,
}
#[derive(Clone)]
pub(crate) struct PreparedSaleEntry {
    pub psbt: Psbt,
    pub standard_indices: Vec<usize>,
    pub scripts: Vec<PreparedSaleScript>,
    pub recovery: Option<recovery::PreparedRecovery>,
}
pub(crate) struct VerifiedSaleBatch {
    context: SaleContext,
    resolved_height: u32,
    observed_at: u64,
    sources_sha256: String,
    pub entries: Vec<PreparedSaleEntry>,
    pub review: SaleBatchReviewV1,
}
fn money(values: impl IntoIterator<Item = u64>) -> Result<u64, String> {
    values
        .into_iter()
        .try_fold(0u64, |a, b| {
            a.checked_add(b).filter(|n| *n <= 2_100_000_000_000_000)
        })
        .ok_or_else(|| "sale.money_range".into())
}
fn request_hash(request: &PsbtBatchRequestV1) -> Result<String, String> {
    let mut request = request.clone();
    request.review = None;
    Ok(
        sha256::Hash::hash(&serde_json::to_vec(&request).map_err(|_| "sale.invalid_request")?)
            .to_string(),
    )
}
fn state(wallet: &ZincWallet) -> Result<String, String> {
    let state = (
        &wallet
            .vault_wallet
            .public_descriptor(bdk_wallet::KeychainKind::External)
            .to_string(),
        wallet.account_generation(),
        wallet.chain_state_generation(),
        wallet.asset_data_generation(),
        wallet.wallet_data_generation(),
        wallet.dapp_read_generation,
        ReviewAuthority::capture(wallet, wallet.signer.is_hardware())?,
    );
    Ok(
        sha256::Hash::hash(&serde_json::to_vec(&state).map_err(|_| "sale.invalid_state")?)
            .to_string(),
    )
}
fn fresh(wallet: &ZincWallet) -> bool {
    let now = wasm_now_secs();
    !wallet.is_syncing
        && wallet.asset_state_is_current()
        && [
            wallet.chain_observed_at_unix,
            wallet.ordinals_observed_at_unix,
        ]
        .iter()
        .all(|at| at.is_some_and(|at| review_evidence_is_fresh(at, now)))
}
fn current(wallet: &ZincWallet, context: &SaleContext, at: u64) -> bool {
    let valid = if let Some(expected) = &context.scope_policy {
        wallet.transaction_scope_tip().is_some() && wallet.scope_policy().as_ref() == Some(expected)
    } else {
        fresh(wallet)
    };
    valid
        && context.authority.matches(wallet)
        && state(wallet).is_ok_and(|s| s == context.state)
        && context.chain_observed == wallet.chain_observed_at_unix
        && context.assets_observed == wallet.ordinals_observed_at_unix
        && context.height == wallet.review_height()
        && review_evidence_is_fresh(at, wasm_now_secs())
}
pub(crate) fn sources(ord: &str, chain: &str) -> String {
    sha256::Hash::hash(
        format!(
            "{}\0{}",
            ord.trim_end_matches('/'),
            chain.trim_end_matches('/')
        )
        .as_bytes(),
    )
    .to_string()
}
impl ZincWallet {
    pub fn capture_sale_review(
        &mut self,
        request: &PsbtBatchRequestV1,
    ) -> Result<SaleReviewCapture, String> {
        self.capture_sale_review_for_signer(request, false)
    }

    /// Review exact sale/package facts using installed hardware public roots.
    /// Device capabilities, execution and returned signatures remain separate.
    pub fn capture_external_sale_review(
        &mut self,
        request: &PsbtBatchRequestV1,
    ) -> Result<SaleReviewCapture, String> {
        self.capture_sale_review_for_signer(request, true)
    }

    fn capture_sale_review_for_signer(
        &mut self,
        request: &PsbtBatchRequestV1,
        external: bool,
    ) -> Result<SaleReviewCapture, String> {
        request.validate()?;
        if external
            && request.entries.iter().any(|e| {
                e.sale
                    .as_ref()
                    .is_some_and(|s| s.action == "authorize-sale")
                    || recovery::requested(e)
            })
        {
            return Err("signing.external_sale_policy_unqualified".into());
        }
        if request.entries.iter().any(|e| {
            e.sale.is_some()
                && e.sale.as_ref().is_none_or(|s| s.action != "authorize-sale")
                && e.options.sighash == Some(0x83)
        }) {
            return Err("signing.commitment_insufficient".into());
        }
        if !fresh(self) {
            return Err("sale.unavailable".into());
        }
        let authority = ReviewAuthority::capture(self, external).map_err(|_| "sale.unavailable")?;
        // Every package is a bounded exact graph with authenticated roots.
        // Explicit declarations cannot invent edges or rewrite transactions.
        if request.entries.len() > crate::sale_package::MAX_PACKAGE_ENTRIES
            || request
                .entries
                .iter()
                .any(|e| e.sale.is_none() || e.purchase.is_some())
        {
            return Err("sale.unsupported_package".into());
        }
        let mut psbts = Vec::new();
        let mut roots = BTreeMap::new();
        let mut parents = BTreeMap::new();
        for entry in &request.entries {
            let mut psbt = Psbt::deserialize(
                &STANDARD
                    .decode(&entry.psbt)
                    .map_err(|_| "sale.invalid_request")?,
            )
            .map_err(|_| "sale.invalid_request")?;
            self.enrich_and_validate_prevouts(&mut psbt)?;
            let mut seen = BTreeSet::new();
            for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
                if !seen.insert(input.previous_output) {
                    return Err("sale.duplicate_input".into());
                }
                let prevout = psbt
                    .spend_utxo(index)
                    .map_err(|_| "sale.missing_prevout")?
                    .clone();
                if let Some(parent) = parents.get(&input.previous_output.txid) {
                    let parent: &Transaction = parent;
                    if parent.output.get(input.previous_output.vout as usize) != Some(&prevout) {
                        return Err("sale.invalid_ancestry".into());
                    }
                } else if roots
                    .insert(input.previous_output, prevout.clone())
                    .is_some_and(|old| old != prevout)
                {
                    return Err("sale.inconsistent_prevout".into());
                }
            }
            parents.insert(psbt.unsigned_tx.compute_txid(), psbt.unsigned_tx.clone());
            psbts.push(psbt);
        }
        crate::sale_package::PackageGraph::resolve(request, &psbts)?;
        if roots.len() > 32 {
            return Err("sale.root_scope_exceeded".into());
        }
        self.sale_reviews.clear();
        Ok(SaleReviewCapture {
            context: SaleContext {
                scope_policy: None,
                authority,
                state: state(self)?,
                chain_observed: self.chain_observed_at_unix,
                assets_observed: self.ordinals_observed_at_unix,
                height: self.chain_tip_height(),
            },
            request: request.clone(),
            psbts,
            roots,
            network: self.network(),
        })
    }

    /// A decoded origin is only a search constraint. Derive the active account's
    /// public keys, then match the executed raw or BIP86-tweaked key. Sibling
    /// accounts, chain 2 identity keys and arbitrary paths are not searched.
    fn resolve_sale_key(
        &self,
        psbt: &Psbt,
        op: &SaleScriptOperationV1,
    ) -> Result<ResolvedSaleKey, String> {
        self.resolve_authorization_key(
            psbt,
            op.input_index,
            &op.public_key,
            &op.key_form,
            op.derivation_path.as_deref(),
            Some(&op.leaf_hash),
        )
    }
    fn resolve_authorization_key(
        &self,
        psbt: &Psbt,
        input_index: usize,
        public_key: &str,
        key_form: &str,
        derivation_path: Option<&str>,
        leaf_hash: Option<&str>,
    ) -> Result<ResolvedSaleKey, String> {
        use bitcoin::bip32::{ChildNumber, DerivationPath};
        if !["raw", "bip86"].contains(&key_form) {
            return Err("signing.invalid_key_form".into());
        }
        let requested = XOnlyPublicKey::from_str(public_key).map_err(|_| "signing.invalid_key")?;
        let input = psbt
            .inputs
            .get(input_index)
            .ok_or("signing.invalid_input")?;
        let coin = u32::from(self.network() != bitcoin::Network::Bitcoin);
        let account = self.active_derivation_account();
        let fixed_index = (self.derivation_mode == crate::builder::DerivationMode::Index)
            .then_some(self.account_index);
        let branches = self.public_account_keys()?;
        let purposes: BTreeSet<_> = branches.iter().map(|branch| branch.purpose).collect();
        let mut hint = derivation_path.map(str::to_owned);
        let origin = input.tap_key_origins.get(&requested);
        if let Some((leaves, (fingerprint, path))) = origin {
            let leaf = leaf_hash
                .map(TapLeafHash::from_str)
                .transpose()
                .map_err(|_| "signing.invalid_leaf")?;
            if *fingerprint != branches[0].fingerprint
                || leaf.is_some() && leaves.is_empty()
                || leaves.len() > 8
                || leaf.is_some_and(|leaf| !leaves.contains(&leaf))
                || leaf.is_none() && !leaves.is_empty()
                || leaves.iter().collect::<BTreeSet<_>>().len() != leaves.len()
            {
                return Err("signing.invalid_origin".into());
            }
            let supplied = format!("m/{path}");
            if hint.as_ref().is_some_and(|p| p != &supplied) {
                return Err("signing.invalid_origin".into());
            }
            hint = Some(supplied);
        }
        let candidates = if let Some(path) = hint {
            let path = DerivationPath::from_str(&path).map_err(|_| "signing.invalid_origin")?;
            let parts = path.as_ref();
            if parts.len() != 5
                || !purposes.iter().any(|purpose| {
                    ChildNumber::from_hardened_idx(*purpose).is_ok_and(|number| number == parts[0])
                })
                || parts[1]
                    != ChildNumber::from_hardened_idx(coin).map_err(|_| "signing.invalid_origin")?
                || parts[2]
                    != ChildNumber::from_hardened_idx(account)
                        .map_err(|_| "signing.invalid_origin")?
            {
                return Err("signing.invalid_origin".into());
            }
            match (parts[3], parts[4]) {
                (ChildNumber::Normal { index: chain }, ChildNumber::Normal { index })
                    if chain <= 1 && fixed_index.map_or(index < 1000, |fixed| index == fixed) =>
                {
                    let ChildNumber::Hardened { index: purpose } = parts[0] else {
                        return Err("signing.invalid_origin".into());
                    };
                    vec![(purpose, chain, index)]
                }
                _ => return Err("signing.invalid_origin".into()),
            }
        } else {
            purposes
                .iter()
                .flat_map(|purpose| {
                    (0..=1).flat_map(move |chain| {
                        let indices = fixed_index.map_or(0..20, |index| index..index + 1);
                        indices.map(move |index| (*purpose, chain, index))
                    })
                })
                .collect()
        };
        for (purpose, chain, index) in candidates {
            if key_form == "bip86" && purpose != 86 {
                continue;
            }
            let branch = branches
                .iter()
                .find(|branch| branch.purpose == purpose)
                .ok_or("signing.key_unavailable")?;
            let key = branch
                .xpub
                .derive_pub(
                    &bitcoin::secp256k1::Secp256k1::verification_only(),
                    &[
                        ChildNumber::from_normal_idx(chain)
                            .map_err(|_| "signing.invalid_origin")?,
                        ChildNumber::from_normal_idx(index)
                            .map_err(|_| "signing.invalid_origin")?,
                    ],
                )
                .map_err(|_| "signing.key_unavailable")?
                .public_key;
            let raw = key.x_only_public_key().0;
            let key = if key_form == "bip86" {
                raw.tap_tweak(&bitcoin::secp256k1::Secp256k1::verification_only(), None)
                    .0
                    .to_x_only_public_key()
            } else {
                raw
            };
            if key == requested {
                return Ok(ResolvedSaleKey {
                    public_key: key,
                    purpose,
                    chain,
                    index,
                    key_form: key_form.into(),
                    path: format!("m/{purpose}'/{coin}'/{account}'/{chain}/{index}"),
                });
            }
        }
        Err("signing.key_not_owned".into())
    }
}

#[cfg(feature = "network")]
impl SaleReviewCapture {
    pub async fn resolve(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedSaleReview, String> {
        // A captured scope cannot be redirected to a different provider,
        // even before the wallet is reacquired for review application.
        if self
            .context
            .scope_policy
            .as_ref()
            .is_some_and(|(expected, _)| {
                expected != &sources(ord.configured_base_url(), esplora_url)
            })
        {
            return Err("authorization.stale_review".into());
        }
        let chain =
            configured_esplora_client(esplora_url).map_err(|_| "sale.backend_unavailable")?;
        let (height, indexed) =
            crate::ancestry::indexed_chain_tip(&chain, ord, self.context.height)
                .await
                .map_err(|error| crate::review_facts::blocked(error.0, None, false))?;
        if height < self.context.height || height > self.context.height.saturating_add(2) {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        use futures_util::{stream, StreamExt};
        const SALE_FETCH_CONCURRENCY: usize = 8;

        let unique_txids: BTreeSet<Txid> = self.roots.keys().map(|op| op.txid).collect();
        let tx_fetches = stream::iter(unique_txids.into_iter().map(|txid| {
            let chain = &chain;
            async move {
                let (tx_res, status_res) =
                    futures_util::future::join(chain.get_tx(&txid), chain.get_tx_status(&txid))
                        .await;
                (txid, tx_res, status_res)
            }
        }))
        .buffer_unordered(SALE_FETCH_CONCURRENCY)
        .collect::<Vec<_>>();

        // Scoped verification checks the exact widths of the freshly fetched
        // parents before issuing strict batches. Ordinary reviews keep their
        // existing concurrent outspend reads.
        let scoped = self.context.scope_policy.as_ref();
        let root_ops: Vec<OutPoint> = if scoped.is_some() {
            Vec::new()
        } else {
            self.roots.keys().copied().collect()
        };
        let use_batch_outspends = crate::restore_batch::restore_batch_lookup_supported(chain.url());
        let outspend_fetches =
            crate::ancestry::fetch_outspends_wave(&chain, &root_ops, use_batch_outspends);

        let (tx_results, fetched_outspends) =
            futures_util::future::join(tx_fetches, outspend_fetches).await;

        let mut fetched_txs: BTreeMap<Txid, (Result<Option<Transaction>, _>, Result<_, _>)> =
            BTreeMap::new();
        for (txid, tx_res, status_res) in tx_results {
            fetched_txs.insert(txid, (tx_res, status_res));
        }

        let mut transactions = BTreeMap::new();
        for (outpoint, expected) in &self.roots {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                transactions.entry(outpoint.txid)
            {
                let (tx_res, status_res) = fetched_txs
                    .remove(&outpoint.txid)
                    .ok_or("sale.backend_unavailable")?;
                let tx = tx_res
                    .map_err(|_| "sale.backend_unavailable")?
                    .ok_or("sale.prevout_unverified")?;
                let status = status_res.map_err(|_| "sale.backend_unavailable")?;
                if tx.compute_txid() != outpoint.txid
                    || !status.confirmed
                    || status
                        .block_height
                        .is_none_or(|h| h > height || h > indexed)
                {
                    return Err("sale.prevout_unverified".into());
                }
                slot.insert(tx);
            }
            if transactions[&outpoint.txid]
                .output
                .get(outpoint.vout as usize)
                != Some(expected)
            {
                return Err("sale.prevout_unverified".into());
            }
            if scoped.is_none()
                && fetched_outspends
                    .get(outpoint)
                    .ok_or("sale.backend_unavailable")?
                    .as_ref()
                    .map_err(|_| "sale.backend_unavailable")?
                    .as_ref()
                    .is_none_or(|s| s.spent)
            {
                return Err("sale.prevout_unverified".into());
            }
        }
        if let Some((_, batch)) = scoped {
            let widths = transactions
                .iter()
                .map(|(id, tx)| (*id, tx.output.len()))
                .collect();
            crate::current_state::check_unspent(
                &chain,
                &widths,
                &self.roots,
                *batch && self.roots.len() > 1,
                4,
            )
            .await
            .map_err(|_| "sale.prevout_unverified")?;
        }
        let utxos = self
            .roots
            .iter()
            .map(|(outpoint, output)| (outpoint.to_string(), output.value.to_sat()))
            .collect::<Vec<_>>();
        let scripts = self
            .roots
            .iter()
            .map(|(outpoint, output)| (outpoint.to_string(), output.script_pubkey.clone()))
            .collect();
        let bounded;
        let resolver = if scoped.is_some() {
            bounded = ord.clone().with_bounded_ancestry_assets();
            &bounded
        } else {
            ord
        };
        let assets = resolver
            .resolve_assets_for_owned_utxos(&utxos, &scripts, self.network)
            .await
            .map_err(|_| "sale.classification_unavailable")?;
        Ok(ResolvedSaleReview {
            capture: self,
            transactions,
            assets,
            observed_at: wasm_now_secs(),
            sources_sha256: sources(ord.configured_base_url(), esplora_url),
            resolved_height: height,
        })
    }
}
impl ZincWallet {
    fn prepare_sale_scripts(
        &self,
        entry: &PsbtSigningEntryV1,
        psbt: &Psbt,
    ) -> Result<Vec<PreparedSaleScript>, String> {
        let sale = entry.sale.as_ref().ok_or("sale.invalid_declaration")?;
        let mut grouped = BTreeMap::<(usize, String), Vec<&SaleScriptOperationV1>>::new();
        for op in sale.script_operations.iter().flatten() {
            grouped
                .entry((op.input_index, op.leaf_hash.clone()))
                .or_default()
                .push(op);
        }
        let mut result = Vec::new();
        let mut finalized_inputs = BTreeSet::new();
        for ((index, _), ops) in grouped {
            if entry.options.finalize && !finalized_inputs.insert(index) {
                return Err("signing.ambiguous_finalization_leaf".into());
            }
            let hash =
                TapLeafHash::from_str(&ops[0].leaf_hash).map_err(|_| "signing.invalid_leaf")?;
            if ops.iter().any(|op| op.leaf_hash != hash.to_string()) {
                return Err("signing.ambiguous_leaf".into());
            }
            let leaf = SaleLeaf::resolve(psbt, index, hash)?;
            let mut operations = Vec::new();
            let mut base_keys = BTreeSet::new();
            for op in ops {
                let key = self.resolve_sale_key(psbt, op)?;
                // Raw and tweaked aliases of one derivation are not two distinct
                // authorization keys, even if the script uses different bytes.
                if !base_keys.insert((key.purpose, key.chain, key.index)) {
                    return Err("signing.key_alias".into());
                }
                let mode = TapSighashType::from_consensus_u8(op.sighash)
                    .map_err(|_| "signing.unsupported_sighash")?;
                operations.push((key, mode));
            }
            if operations.iter().any(|(_, mode)| {
                matches!(
                    mode,
                    TapSighashType::Single | TapSighashType::SinglePlusAnyoneCanPay
                )
            }) && index >= psbt.outputs.len()
            {
                return Err("signing.missing_single_output".into());
            }
            if sale.action == "authorize-sale" {
                leaf.validate_disposal_modes(
                    &operations
                        .iter()
                        .map(|(k, m)| (k.public_key, *m))
                        .collect::<Vec<_>>(),
                    psbt.inputs[index].sighash_type,
                )?;
            } else {
                leaf.validate_modes(
                    &operations
                        .iter()
                        .map(|(k, m)| (k.public_key, *m))
                        .collect::<Vec<_>>(),
                    psbt.inputs[index].sighash_type,
                )?;
            }
            if entry
                .options
                .sighash
                .is_some_and(|mode| operations.iter().any(|(_, m)| *m as u8 != mode))
            {
                return Err("signing.conflicting_sighash".into());
            }
            for (key, _) in &operations {
                if psbt.inputs[index]
                    .tap_script_sigs
                    .contains_key(&(key.public_key, hash))
                {
                    return Err("signing.already_signed".into());
                }
            }
            if entry.options.finalize {
                leaf.preflight_finalization(
                    psbt,
                    index,
                    &operations
                        .iter()
                        .map(|(k, m)| (k.public_key, *m))
                        .collect::<Vec<_>>(),
                )?;
            }
            result.push(PreparedSaleScript {
                input_index: index,
                leaf,
                operations,
            });
        }
        Ok(result)
    }

    pub fn apply_sale_review(
        &mut self,
        resolved: ResolvedSaleReview,
    ) -> Result<SaleBatchReviewV1, String> {
        let ResolvedSaleReview {
            capture,
            transactions,
            assets,
            observed_at,
            sources_sha256,
            resolved_height,
        } = resolved;
        if !current(self, &capture.context, observed_at) {
            return Err("sale.stale_review".into());
        }
        let mut known = HashMap::<(Txid, u32), Vec<(String, u64)>>::new();
        let mut asset_ids = BTreeSet::new();
        for asset in &assets.inscriptions {
            if !asset_ids.insert(&asset.id)
                || !capture.roots.contains_key(&asset.satpoint.outpoint)
                || capture.roots[&asset.satpoint.outpoint].value.to_sat() <= asset.satpoint.offset
            {
                return Err("sale.classification_mismatch".into());
            }
            known
                .entry((asset.satpoint.outpoint.txid, asset.satpoint.outpoint.vout))
                .or_default()
                .push((asset.id.clone(), asset.satpoint.offset));
        }
        if assets.protected_outpoints.iter().any(|outpoint| {
            !known.contains_key(&(outpoint.txid, outpoint.vout))
                && !assets.outpoint_runes.contains_key(outpoint)
                && !assets.rare_sat_outpoints.contains_key(outpoint)
        }) {
            return Err("sale.classification_unavailable".into());
        }
        // Complete root observations must agree with the current local wallet,
        // including co-located assets. Neither source silently overrides drift.
        for (outpoint, output) in &capture.roots {
            if self.owns_output_script(&output.script_pubkey) {
                if !self.signing_input_is_classified(outpoint) {
                    return Err("sale.classification_unavailable".into());
                }
                let local: BTreeSet<_> = self
                    .signing_inscriptions()
                    .filter(|a| a.satpoint.outpoint == *outpoint)
                    .map(|a| (a.id.clone(), a.satpoint.offset))
                    .collect();
                let remote: BTreeSet<_> = known
                    .get(&(outpoint.txid, outpoint.vout))
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                if local != remote {
                    return Err("sale.classification_mismatch".into());
                }
            }
        }
        // The initial sale slice deliberately refuses Rune/rare-sat-bearing
        // sources rather than inventing an asset-disposal authorization for them.
        if !assets.outpoint_runes.is_empty()
            || !assets.rare_sat_outpoints.is_empty()
            || capture.roots.keys().any(|outpoint| {
                self.signing_input_has_runes(outpoint)
                    || self.signing_rare_sats().any(|(o, _)| o == outpoint)
            })
        {
            return Err("sale.additional_asset_authorization_required".into());
        }
        let mut prepared = Vec::new();
        for (entry, original) in capture.request.entries.iter().zip(&capture.psbts) {
            let mut psbt = original.clone();
            for (index, input) in psbt.inputs.iter_mut().enumerate() {
                let outpoint = psbt.unsigned_tx.input[index].previous_output;
                input.non_witness_utxo = transactions.get(&outpoint.txid).cloned().or_else(|| {
                    capture
                        .psbts
                        .iter()
                        .find(|parent| parent.unsigned_tx.compute_txid() == outpoint.txid)
                        .map(|parent| parent.unsigned_tx.clone())
                });
                if input.non_witness_utxo.is_none() {
                    return Err("sale.prevout_unverified".into());
                }
            }
            self.enrich_and_validate_prevouts(&mut psbt)?;
            if recovery::requested(entry) {
                let recovery = self.prepare_return_authorization(
                    entry,
                    &psbt,
                    &capture.request,
                    &capture.psbts,
                )?;
                prepared.push(PreparedSaleEntry {
                    psbt,
                    standard_indices: vec![],
                    scripts: vec![],
                    recovery: Some(recovery),
                });
                continue;
            }
            let scripts = self.prepare_sale_scripts(entry, &psbt)?;
            let custom: BTreeSet<_> = scripts.iter().map(|s| s.input_index).collect();
            let selected = entry
                .options
                .sign_inputs
                .as_ref()
                .ok_or("sale.explicit_selection_required")?;
            let mut selected_set = BTreeSet::new();
            for index in selected {
                if *index >= psbt.inputs.len() || !selected_set.insert(*index) {
                    return Err("sale.invalid_selection".into());
                }
            }
            if selected.is_empty() || !custom.is_subset(&selected_set) || entry.operations.is_some()
            {
                return Err("sale.invalid_selection".into());
            }
            if selected.iter().any(|index| {
                !custom.contains(index)
                    && psbt.inputs[*index]
                        .sighash_type
                        .is_some_and(|mode| mode.to_u32() == 0x83)
            }) {
                return Err("signing.commitment_insufficient".into());
            }
            let standard_indices = selected
                .iter()
                .filter(|i| !custom.contains(i))
                .copied()
                .collect::<Vec<_>>();
            if !standard_indices.is_empty() {
                // Validate the caller's records before BDK enrichment can
                // replace or normalize them into a descriptor key-path spend.
                entry.verify_prepared_operations(&psbt, &standard_indices, self.network())?;
                let mut options = entry.options.clone();
                options.sign_inputs = Some(standard_indices.clone());
                options.finalize = false;
                let (_, enriched, _) = self.prepare_selected_psbt(
                    &ZincWallet::encode_psbt_base64(&psbt),
                    Some(&options),
                    false,
                )?;
                // Standard operations retain the descriptor-key-only contract.
                // A supplied leaf or merkle root must never make BDK sign an
                // unapproved script operation through this separate sale path.
                entry.verify_prepared_operations(&enriched, &standard_indices, self.network())?;
                psbt = enriched;
            }
            prepared.push(PreparedSaleEntry {
                psbt,
                standard_indices,
                scripts,
                recovery: None,
            });
        }
        // Every branch of a newly funded script must be disclosed, parsed and
        // controlled by this account. A sibling hash or one selected owned key
        // alone cannot establish recoverability of the entire funding output.
        let graph = crate::sale_package::PackageGraph::resolve(&capture.request, &capture.psbts)?;
        let mut controlled = BTreeSet::new();
        let parent_ids = prepared
            .iter()
            .map(|p| p.psbt.unsigned_tx.compute_txid())
            .collect::<BTreeSet<_>>();
        let disposal_package = capture.request.entries.iter().any(|e| {
            e.sale
                .as_ref()
                .is_some_and(|s| s.action == "authorize-sale")
        });
        for child in &prepared {
            for script in &child.scripts {
                let outpoint = child.psbt.unsigned_tx.input[script.input_index].previous_output;
                if !parent_ids.contains(&outpoint.txid) {
                    continue;
                }
                if disposal_package {
                    self.verify_conditional_sale_control(&child.psbt, script.input_index)?;
                    controlled.insert(outpoint);
                    continue;
                }
                let leaves = SaleLeaf::complete_tree(&child.psbt, script.input_index)?;
                let mut proof = child.psbt.clone();
                proof.inputs[script.input_index].tap_key_origins.clear();
                for leaf in &leaves {
                    for (key, internal) in leaf
                        .keys
                        .iter()
                        .map(|k| (*k, false))
                        .chain([(leaf.control.internal_key, true)])
                    {
                        let mut op = SaleScriptOperationV1 {
                            input_index: script.input_index,
                            public_key: key.to_string(),
                            leaf_hash: leaf.hash.to_string(),
                            key_form: "raw".into(),
                            sighash: 0,
                            derivation_path: None,
                        };
                        if self.resolve_sale_key(&proof, &op).is_err() {
                            op.key_form = "bip86".into();
                            if internal || self.resolve_sale_key(&proof, &op).is_err() {
                                return Err("sale.unverified_parent_control".into());
                            }
                        }
                    }
                }
                controlled.insert(outpoint);
            }
        }
        if !graph.explicit && prepared.len() > 1 && controlled.len() != 1 {
            return Err("sale.invalid_parent_scope".into());
        }
        let mut reviews = Vec::new();
        for (position, (entry, prepared_entry)) in
            capture.request.entries.iter().zip(&prepared).enumerate()
        {
            let psbt = &prepared_entry.psbt;
            let sale = entry.sale.as_ref().ok_or("sale.invalid_declaration")?;
            if prepared_entry.recovery.is_some() {
                reviews.push(self.review_return_authorization(
                    entry,
                    prepared_entry,
                    &known,
                    &capture.request,
                    position,
                    &graph,
                )?);
                continue;
            }
            if sale.action == "authorize-sale" {
                let review = self.review_conditional_sale(
                    entry,
                    prepared_entry,
                    &known,
                    &capture.request,
                    position,
                    &graph,
                )?;
                reviews.push(review);
                continue;
            }
            let mut input_set = BTreeSet::new();
            let mut owned_indices = BTreeSet::new();
            for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
                input_set.insert((input.previous_output.txid, input.previous_output.vout));
                let output = psbt.spend_utxo(index).map_err(|_| "sale.missing_prevout")?;
                if self.owns_output_script(&output.script_pubkey)
                    || controlled.contains(&input.previous_output)
                    || prepared_entry
                        .scripts
                        .iter()
                        .any(|s| s.input_index == index)
                {
                    owned_indices.insert(index);
                }
            }
            let selected: BTreeSet<_> = entry
                .options
                .sign_inputs
                .as_ref()
                .ok_or("sale.explicit_selection_required")?
                .iter()
                .copied()
                .collect();
            if !selected.is_subset(&owned_indices) {
                return Err("sale.unowned_selection".into());
            }
            let input_known: HashMap<_, _> = known
                .iter()
                .filter(|(outpoint, _)| input_set.contains(outpoint))
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            let mut analysis = analyze_psbt_with_context(
                psbt,
                &ShieldContext {
                    known_inscriptions: &input_known,
                    known_runes: &KnownRunes::new(),
                    known_rare_sats: &KnownRareSats::new(),
                    input_scope: None,
                    network: self.network(),
                    mint_terms: &HashMap::new(),
                    assets_verified: true,
                },
            )
            .map_err(|_| "sale.analysis_failed")?;
            self.apply_wallet_context_to_analysis(&mut analysis);
            crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
            for index in &owned_indices {
                analysis.inputs[*index].is_mine = true;
            }
            let input_value = money(
                (0..psbt.inputs.len())
                    .map(|i| psbt.spend_utxo(i).map_or(u64::MAX, |o| o.value.to_sat())),
            )?;
            let output_value = money(psbt.unsigned_tx.output.iter().map(|o| o.value.to_sat()))?;
            let fee = input_value
                .checked_sub(output_value)
                .ok_or("sale.outputs_exceed_inputs")?;
            if !analysis.sat_flow_reliable
                || !analysis.inscriptions_burned.is_empty()
                || fee != sale.miner_fee_sats
            {
                return Err("sale.fee_or_asset_preservation_failed".into());
            }
            if fee > crate::builder::ABSURD_FEE_SATS {
                let ceiling = crate::ordinals::shield::estimate_signed_vsize(psbt)
                    .map_or(crate::builder::ABSURD_UNESTIMATED_FEE_SATS, |size| {
                        crate::builder::ABSURD_FEE_RATE_SAT_VB.saturating_mul(size)
                    });
                if fee > ceiling {
                    return Err("sale.absurd_fee".into());
                }
            }
            let mut expected = BTreeSet::new();
            let mut sold = Vec::new();
            let mut inscribed_inputs = BTreeSet::new();
            let mut asset_outputs = BTreeSet::new();
            let mut base = 0u64;
            for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
                let value = psbt
                    .spend_utxo(index)
                    .map_err(|_| "sale.missing_prevout")?
                    .value
                    .to_sat();
                let source = (input.previous_output.txid, input.previous_output.vout);
                for (id, offset) in input_known.get(&source).into_iter().flatten() {
                    if (!owned_indices.contains(&index)
                        && !["accept-offer", "authorize-counter"].contains(&sale.action.as_str()))
                        || *offset >= value
                    {
                        return Err("sale.foreign_or_invalid_asset".into());
                    }
                    expected.insert(id.clone());
                    inscribed_inputs.insert(index);
                    let dest = analysis
                        .inscription_destinations
                        .get(id)
                        .ok_or("sale.asset_identity_unverified")?;
                    let vout = dest.vout.ok_or("sale.asset_preservation_failed")?;
                    let output = psbt
                        .unsigned_tx
                        .output
                        .get(vout as usize)
                        .ok_or("sale.asset_preservation_failed")?;
                    let start = money(
                        psbt.unsigned_tx.output[..vout as usize]
                            .iter()
                            .map(|o| o.value.to_sat()),
                    )?;
                    if base < start
                        || base
                            .checked_add(value)
                            .is_none_or(|end| end > start + output.value.to_sat())
                        || output.script_pubkey.is_op_return()
                    {
                        return Err("sale.postage_not_preserved".into());
                    }
                    let destination = OutPoint::new(psbt.unsigned_tx.compute_txid(), vout);
                    if ["recover-piece", "accept-offer", "authorize-counter"]
                        .contains(&sale.action.as_str())
                        && !self.vault_wallet.is_mine(output.script_pubkey.clone())
                        || sale.action == "move-into-sale-script"
                            && !controlled.contains(&destination)
                    {
                        return Err("sale.invalid_asset_destination".into());
                    }
                    asset_outputs.insert(vout as usize);
                    sold.push(SaleAssetV1 {
                        id: id.clone(),
                        source_outpoint: input.previous_output.to_string(),
                        source_offset: *offset,
                        destination_vout: vout,
                        destination_offset: dest.offset,
                        destination_address: bitcoin::Address::from_script(
                            &output.script_pubkey,
                            self.network(),
                        )
                        .map_err(|_| "sale.invalid_asset_destination")?
                        .to_string(),
                        source_postage_sats: value,
                        output_value_sats: output.value.to_sat(),
                        destination_role: ["accept-offer", "authorize-counter"]
                            .contains(&sale.action.as_str())
                            .then(|| "wallet-ordinals".into()),
                    });
                }
                base = money([base, value])?;
            }
            if expected != sale.inscription_ids.iter().cloned().collect() {
                return Err("sale.asset_set_mismatch".into());
            }
            let mut payout_address = None;
            let mut payout_sats = 0;
            if let Some(payout) = &sale.payout {
                let output = psbt
                    .unsigned_tx
                    .output
                    .get(payout.output_index)
                    .ok_or("sale.invalid_payout")?;
                if asset_outputs.contains(&payout.output_index)
                    || !self.owns_output_script(&output.script_pubkey)
                    || output.value.to_sat() != payout.amount_sats
                {
                    return Err("sale.invalid_payout".into());
                }
                payout_sats = payout.amount_sats;
                payout_address = Some(
                    bitcoin::Address::from_script(&output.script_pubkey, self.network())
                        .map_err(|_| "sale.invalid_payout")?
                        .to_string(),
                );
            }
            let cardinal_inputs = money(
                owned_indices
                    .iter()
                    .filter(|i| !inscribed_inputs.contains(i))
                    .map(|i| psbt.spend_utxo(*i).map_or(u64::MAX, |o| o.value.to_sat())),
            )?;
            let cardinal_returns = money(
                psbt.unsigned_tx
                    .output
                    .iter()
                    .enumerate()
                    .filter(|(i, o)| {
                        !asset_outputs.contains(i)
                            && sale.payout.as_ref().is_none_or(|p| p.output_index != *i)
                            && (self.owns_output_script(&o.script_pubkey)
                                || controlled.contains(&OutPoint::new(
                                    psbt.unsigned_tx.compute_txid(),
                                    *i as u32,
                                )))
                    })
                    .map(|(_, o)| o.value.to_sat()),
            )?;
            let contribution = cardinal_inputs.saturating_sub(cardinal_returns);
            if contribution > sale.max_cardinal_contribution_sats {
                return Err("sale.cardinal_contribution_exceeded".into());
            }
            let alternatives = graph.alternatives[position]
                .iter()
                .map(|i| capture.request.entries[*i].id.clone())
                .collect();
            // Propagate only independently established offsets after the whole
            // parent policy succeeded. A raw parent was never sufficient.
            if prepared.len() > 1 {
                for asset in &sold {
                    known
                        .entry((psbt.unsigned_tx.compute_txid(), asset.destination_vout))
                        .or_default()
                        .push((asset.id.clone(), asset.destination_offset));
                }
            }
            let mixed = prepared_entry.scripts.iter().any(|s| {
                s.operations
                    .iter()
                    .any(|(_, m)| !matches!(m, TapSighashType::Default | TapSighashType::All))
            });
            reviews.push(SaleEntryReviewV1 {
                id: entry.id.clone(),
                analysis,
                action: SaleActionSemanticsV1 {
                    conditional_sale: None,
                    conditional_recovery: None,
                    version: 1,
                    action: sale.action.clone(),
                    evidence_status: "verified-current-sources".into(),
                    unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
                    inscriptions: sold,
                    payout_address,
                    payout_sats,
                    miner_fee_sats: fee,
                    cardinal_contribution_sats: contribution,
                    max_cardinal_contribution_sats: sale.max_cardinal_contribution_sats,
                    commitment_scope: if mixed {
                        "mandatory-same-input-all-signature"
                    } else {
                        "exact-transaction"
                    }
                    .into(),
                    outcome: "authorization-requested".into(),
                    parent_entry_id: sale.parent_entry_id.clone(),
                    mutually_exclusive_with: alternatives,
                    package: graph.facts(&capture.request, position),
                    offer: None,
                    script_conditions: prepared_entry
                        .scripts
                        .iter()
                        .filter_map(|s| match s.leaf.conditions() {
                            Ok(conditions) if !conditions.is_empty() => {
                                Some(Ok(SaleScriptConditionsV1 {
                                    input_index: s.input_index,
                                    leaf_hash: s.leaf.hash.to_string(),
                                    conditions,
                                }))
                            }
                            Ok(_) => None,
                            Err(error) => Some(Err(error)),
                        })
                        .collect::<Result<Vec<_>, String>>()?,
                },
            });
        }
        crate::generic_offer::validate(
            self,
            &capture.request,
            &prepared,
            &mut reviews,
            &controlled,
            resolved_height,
        )?;
        let review = SaleBatchReviewV1 {
            version: 1,
            entries: reviews,
        };
        // A late async resolution cannot grow an unbounded proof cache. Only
        // this completed review remains authoritative; an evicted review fails
        // closed at preflight/signing rather than reviving another request.
        self.sale_reviews.clear();
        self.sale_reviews.insert(
            request_hash(&capture.request)?,
            VerifiedSaleBatch {
                context: capture.context,
                resolved_height,
                observed_at,
                sources_sha256,
                entries: prepared,
                review: review.clone(),
            },
        );
        Ok(review)
    }
    pub(crate) fn require_sale_review(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<&VerifiedSaleBatch, String> {
        let proof = self
            .sale_reviews
            .get(&request_hash(request)?)
            .ok_or("sale.review_required")?;
        if !current(self, &proof.context, proof.observed_at) {
            return Err("sale.stale_review".into());
        }
        if request.entries.iter().any(|entry| {
            entry.sale.as_ref().is_some_and(|sale| {
                sale.action != "recover-funds"
                    && sale.offer.as_ref().is_some_and(|offer| {
                        self.chain_tip_height().max(proof.resolved_height)
                            >= offer.approval_expires_at_height
                    })
            })
        }) {
            return Err("offer.approval_expired_or_unbounded".into());
        }
        Ok(proof)
    }
    pub fn sale_review_sources_match(
        &self,
        request: &PsbtBatchRequestV1,
        ord: &str,
        chain: &str,
    ) -> Result<bool, String> {
        Ok(self.require_sale_review(request)?.sources_sha256 == sources(ord, chain))
    }
    pub fn get_sale_review(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<SaleBatchReviewV1, String> {
        Ok(self.require_sale_review(request)?.review.clone())
    }
}

impl ZincWallet {
    pub(crate) fn sale_signing_plan(
        &self,
        request: &PsbtBatchRequestV1,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        use crate::psbt_batch::{
            input_key_sources, PsbtBatchSigningPlanV1, PsbtEntrySigningPlanV1,
            ResolvedPsbtOperationV1,
        };
        let proof = self.require_sale_review(request)?;
        let mut entries = Vec::new();
        for (entry_index, (entry, prepared)) in
            request.entries.iter().zip(&proof.entries).enumerate()
        {
            let mut operations = Vec::new();
            for index in &prepared.standard_indices {
                let keys = input_key_sources(&prepared.psbt, *index)?;
                if keys.len() != 1 {
                    return Err("signing.ambiguous_key".into());
                }
                let (public_key, derivation_path) = keys[0].clone();
                let prevout = prepared
                    .psbt
                    .spend_utxo(*index)
                    .map_err(|_| "signing.missing_prevout")?;
                let taproot = prevout.script_pubkey.is_p2tr();
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: *index,
                    public_key,
                    derivation_path,
                    address: bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "signing.invalid_address")?
                        .to_string(),
                    outpoint: prepared.psbt.unsigned_tx.input[*index]
                        .previous_output
                        .to_string(),
                    value_sats: prevout.value.to_sat(),
                    kind: if taproot {
                        "p2tr-key-path"
                    } else {
                        "ecdsa-key"
                    }
                    .into(),
                    sighash: prepared.psbt.inputs[*index]
                        .sighash_type
                        .map_or(u8::from(!taproot), |s| s.to_u32() as u8),
                    leaf_hash: None,
                    key_form: None,
                });
            }
            for script in &prepared.scripts {
                let index = script.input_index;
                let prevout = prepared
                    .psbt
                    .spend_utxo(index)
                    .map_err(|_| "signing.missing_prevout")?;
                for (key, mode) in &script.operations {
                    operations.push(ResolvedPsbtOperationV1 {
                        input_index: index,
                        public_key: key.public_key.to_string(),
                        derivation_path: key.path.clone(),
                        address: bitcoin::Address::from_script(
                            &prevout.script_pubkey,
                            self.network(),
                        )
                        .map_err(|_| "signing.invalid_address")?
                        .to_string(),
                        outpoint: prepared.psbt.unsigned_tx.input[index]
                            .previous_output
                            .to_string(),
                        value_sats: prevout.value.to_sat(),
                        kind: if entry
                            .sale
                            .as_ref()
                            .is_some_and(|s| s.action == "authorize-sale")
                        {
                            "p2tr-sale-authorization"
                        } else {
                            "p2tr-script-path"
                        }
                        .into(),
                        sighash: *mode as u8,
                        leaf_hash: Some(script.leaf.hash.to_string()),
                        key_form: Some(key.key_form.clone()),
                    });
                }
            }
            if let Some(recovery) = &prepared.recovery {
                let prevout = prepared
                    .psbt
                    .spend_utxo(0)
                    .map_err(|_| "recovery.missing_prevout")?;
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: 0,
                    public_key: recovery.key.public_key.to_string(),
                    derivation_path: recovery.key.path.clone(),
                    address: bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "recovery.invalid_source")?
                        .to_string(),
                    outpoint: prepared.psbt.unsigned_tx.input[0]
                        .previous_output
                        .to_string(),
                    value_sats: prevout.value.to_sat(),
                    kind: "p2tr-recovery-authorization".into(),
                    sighash: 0x81,
                    leaf_hash: None,
                    key_form: Some(recovery.key.key_form.clone()),
                });
            }
            let review = &proof.review.entries[entry_index];
            let constrained = review.action.evidence_status == "verified-current-sources"
                && ["exact-transaction", "mandatory-same-input-all-signature"]
                    .contains(&review.action.commitment_scope.as_str());
            let mut review_facts = crate::review_facts::derive_review_facts(
                &prepared.psbt,
                &review.analysis,
                &operations,
                |script| self.owns_output_script(script),
                constrained,
            );
            if review.action.conditional_sale.is_some() {
                if review_facts.level == crate::ordinals::shield::WarningLevel::Danger {
                    return Err("sale.conditional_review_inconsistent".into());
                }
                review_facts.reasons = vec![crate::review_facts::ReviewReasonV1::new(
                    crate::review_facts::ReviewReasonCodeV1::ConditionalSale,
                    None,
                )];
            }
            if review.action.conditional_recovery.is_some() {
                if review_facts.level == crate::ordinals::shield::WarningLevel::Danger {
                    return Err("recovery.inconsistent_review".into());
                }
                review_facts.reasons = vec![crate::review_facts::ReviewReasonV1::new(
                    crate::review_facts::ReviewReasonCodeV1::ConditionalRecovery,
                    None,
                )];
            }
            entries.push(PsbtEntrySigningPlanV1 {
                review_facts,
                id: entry.id.clone(),
                unsigned_txid: prepared.psbt.unsigned_tx.compute_txid().to_string(),
                input_count: prepared.psbt.inputs.len(),
                operations,
                finalize: entry.options.finalize,
            });
        }
        let plan = PsbtBatchSigningPlanV1 {
            version: 1,
            request_sha256: request_hash(request)?,
            state_sha256: state(self)?,
            entries,
        };
        plan.validate()?;
        if request.review.as_ref().is_some_and(|r| {
            r.request_sha256 != plan.request_sha256 || r.state_sha256 != plan.state_sha256
        }) {
            return Err("sale.stale_review".into());
        }
        Ok(plan)
    }
    pub(crate) fn sign_sale_batch(
        &mut self,
        request: &PsbtBatchRequestV1,
    ) -> Result<Vec<crate::psbt_batch::SignedPsbtEntryV1>, String> {
        // All entries and all operations are resolved and validated before any
        // temporary key exists; no callback can receive one mixed-mode subset.
        self.sale_signing_plan(request)?;
        let prepared = self.require_sale_review(request)?.entries.clone();
        let mut results = Vec::new();
        for (entry, prepared) in request.entries.iter().zip(prepared) {
            results.push(self.sign_prepared_authorization_entry(entry, prepared)?);
        }
        if serde_json::to_vec(&results)
            .map_err(|_| "sale.invalid_result")?
            .len()
            > 2 * 1024 * 1024
        {
            return Err("sale.result_too_large".into());
        }
        Ok(results)
    }
    pub(crate) fn sign_prepared_authorization_entry(
        &self,
        entry: &PsbtSigningEntryV1,
        prepared: PreparedSaleEntry,
    ) -> Result<crate::psbt_batch::SignedPsbtEntryV1, String> {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
        use bitcoin::sighash::{Prevouts, SighashCache};
        struct EphemeralKeypair(Keypair);
        impl Drop for EphemeralKeypair {
            fn drop(&mut self) {
                self.0.non_secure_erase();
            }
        }
        let layout = self.signing_layout.ok_or("signing.capability_missing")?;
        let secp = Secp256k1::new();
        let original = Psbt::deserialize(
            &STANDARD
                .decode(&entry.psbt)
                .map_err(|_| "sale.invalid_request")?,
        )
        .map_err(|_| "sale.invalid_request")?;
        let mut psbt = prepared.psbt;
        if !prepared.standard_indices.is_empty() {
            self.sign_selected_with_temporary_signers(
                &self.vault_wallet,
                layout.vault,
                &mut psbt,
                &prepared.standard_indices,
            )?;
            if let Some(wallet) = &self.payment_wallet {
                self.sign_selected_with_temporary_signers(
                    wallet,
                    layout.payment.ok_or("signing.capability_missing")?,
                    &mut psbt,
                    &prepared.standard_indices,
                )?;
            }
            for index in &prepared.standard_indices {
                let before = &original.inputs[*index];
                let after = &psbt.inputs[*index];
                if before.tap_key_sig == after.tap_key_sig
                    && before.partial_sigs == after.partial_sigs
                {
                    return Err("signing.no_signature_produced".into());
                }
                self.verify_selected_software_signatures(&psbt, *index)?;
            }
        }
        if let Some(recovery) = &prepared.recovery {
            let key = &recovery.key;
            let mut secret = self.derive_private_key_internal(
                key.purpose,
                self.active_derivation_account(),
                key.chain,
                key.index,
            )?;
            let raw = EphemeralKeypair(Keypair::from_secret_key(&secp, &secret));
            secret.non_secure_erase();
            let internal = EphemeralKeypair(if key.key_form == "bip86" {
                raw.0.tap_tweak(&secp, None).to_keypair()
            } else {
                raw.0
            });
            if internal.0.x_only_public_key().0 != key.public_key {
                return Err("recovery.key_mismatch".into());
            }
            let signer = EphemeralKeypair(
                internal
                    .0
                    .tap_tweak(&secp, recovery.merkle_root)
                    .to_keypair(),
            );
            let expected = ScriptBuf::new_p2tr_tweaked(
                bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
                    signer.0.x_only_public_key().0,
                ),
            );
            if psbt
                .spend_utxo(0)
                .map_err(|_| "recovery.missing_prevout")?
                .script_pubkey
                != expected
            {
                return Err("recovery.key_mismatch".into());
            }
            let prevout = psbt.spend_utxo(0).map_err(|_| "recovery.missing_prevout")?;
            let hash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(0, &Prevouts::One(0, prevout), recovery.sighash)
                .map_err(|_| "recovery.invalid_sighash")?;
            psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
                signature: secp
                    .sign_schnorr(&Message::from_digest(hash.to_byte_array()), &signer.0),
                sighash_type: recovery.sighash,
            });
            self.verify_selected_software_signatures(&psbt, 0)?;
        }
        for script in &prepared.scripts {
            let prevouts = (0..psbt.inputs.len())
                .map(|i| psbt.spend_utxo(i).cloned())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "signing.missing_prevout")?;
            for (key, mode) in &script.operations {
                let mut secret = self.derive_private_key_internal(
                    key.purpose,
                    self.active_derivation_account(),
                    key.chain,
                    key.index,
                )?;
                let raw = EphemeralKeypair(Keypair::from_secret_key(&secp, &secret));
                secret.non_secure_erase();
                let signer = EphemeralKeypair(if key.key_form == "bip86" {
                    raw.0.tap_tweak(&secp, None).to_keypair()
                } else {
                    raw.0
                });
                if signer.0.x_only_public_key().0 != key.public_key {
                    return Err("signing.key_mismatch".into());
                }
                let hash = SighashCache::new(&psbt.unsigned_tx)
                    .taproot_script_spend_signature_hash(
                        script.input_index,
                        &Prevouts::All(&prevouts),
                        script.leaf.hash,
                        *mode,
                    )
                    .map_err(|_| "signing.invalid_sighash")?;
                let sig = bitcoin::taproot::Signature {
                    signature: secp
                        .sign_schnorr(&Message::from_digest(hash.to_byte_array()), &signer.0),
                    sighash_type: *mode,
                };
                script
                    .leaf
                    .verify_signature(&psbt, script.input_index, key.public_key, &sig)?;
                psbt.inputs[script.input_index]
                    .tap_script_sigs
                    .insert((key.public_key, script.leaf.hash), sig);
            }
        }
        if entry.options.finalize {
            self.finalize_selected_inputs(&mut psbt, &prepared.standard_indices)?;
            for script in &prepared.scripts {
                script.leaf.finalize(&mut psbt, script.input_index)?;
            }
        }
        let selected = entry
            .options
            .sign_inputs
            .as_ref()
            .ok_or("sale.explicit_selection_required")?;
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            if !selected.contains(&index) {
                *input = original.inputs[index].clone();
            }
        }
        psbt.outputs = original.outputs;
        Ok(crate::psbt_batch::SignedPsbtEntryV1 {
            id: entry.id.clone(),
            psbt: Self::encode_psbt_base64(&psbt),
            encoding: "base64".into(),
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod public_key_tests;
