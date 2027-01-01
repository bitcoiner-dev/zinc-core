//! Core-owned, operation-local provenance for a clean pending CPFP output.
//! Captures and resolved proofs have no host constructor or deserializer.
#[cfg(feature = "network")]
use crate::builder::{configured_esplora_client, SyncSleeper};
use crate::builder::{wasm_now_secs, ZincWallet};
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};
#[cfg(feature = "network")]
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet, HashSet};

mod rune_change;
mod transfer_change;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferChange {
    Rune,
    Inscription,
}

pub(crate) const MAX_TRANSACTIONS: usize = 89;
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) const MAX_ANCESTORS: usize = 25;
pub(crate) const MAX_DEPTH: usize = 25;
pub(crate) const MAX_BODY: usize = 400_000;
pub(crate) const MAX_BYTES: usize = 4 * 1024 * 1024;
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) const MAX_VBYTES: usize = 101_000;
const MAX_IO: usize = 2500;
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) const MAX_ROOTS: usize = 64;
pub(crate) const LIFETIME: u64 = 120;
fn unavailable() -> String {
    "cpfp.anchor_provenance_unavailable".into()
}
fn limit() -> String {
    "cpfp.anchor_resource_limit".into()
}
fn witness_refusal() -> String {
    "cpfp.anchor_envelope_capable_input".into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Context {
    pub(crate) descriptors: Vec<String>,
    pub(crate) account: u64,
    pub(crate) chain: u64,
    pub(crate) assets: u64,
    pub(crate) reads: u64,
    pub(crate) height: u32,
    pub(crate) tip: bitcoin::BlockHash,
}
impl Context {
    pub(crate) fn capture(wallet: &ZincWallet) -> Result<Self, String> {
        let now = wasm_now_secs();
        if wallet.is_syncing
            || !wallet.asset_state_is_current()
            || [
                wallet.chain_observed_at_unix,
                wallet.ordinals_observed_at_unix,
            ]
            .iter()
            .any(|at| at.is_none_or(|at| at > now || now - at > LIFETIME))
        {
            return Err("cpfp.anchor_stale".into());
        }
        // The admitted own-input model is the installed standard account layout,
        // not arbitrary imported scripts or host-authored ownership claims.
        wallet.public_account_keys()?;
        for wallet in std::iter::once(&wallet.vault_wallet).chain(wallet.payment_wallet.iter()) {
            for branch in [
                bdk_wallet::KeychainKind::External,
                bdk_wallet::KeychainKind::Internal,
            ] {
                use bdk_wallet::miniscript::{descriptor::ShInner, Descriptor};
                match wallet.public_descriptor(branch) {
                    Descriptor::Tr(tr) if tr.tap_tree().is_none() => {}
                    Descriptor::Wpkh(_) | Descriptor::Pkh(_) => {}
                    Descriptor::Sh(sh) if matches!(sh.as_inner(), ShInner::Wpkh(_)) => {}
                    _ => return Err(witness_refusal()),
                }
            }
        }
        Ok(Self {
            descriptors: std::iter::once(&wallet.vault_wallet)
                .chain(wallet.payment_wallet.iter())
                .flat_map(|w| {
                    [
                        bdk_wallet::KeychainKind::External,
                        bdk_wallet::KeychainKind::Internal,
                    ]
                    .map(|k| w.public_descriptor(k).to_string())
                })
                .collect(),
            account: wallet.account_generation(),
            chain: wallet.chain_state_generation(),
            assets: wallet.asset_data_generation(),
            reads: wallet.dapp_read_generation,
            height: wallet.chain_tip_height(),
            tip: wallet.vault_wallet.local_chain().tip().hash(),
        })
    }
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
struct GraphTx {
    tx: Transaction,
    confirmed: bool,
}
/// Immutable wallet/chain capture. Neither PSBT metadata nor display state constructs it.
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub struct CpfpAnchorCapture {
    context: Context,
    anchor: OutPoint,
    value: u64,
    network: bitcoin::Network,
    graph: BTreeMap<Txid, GraphTx>,
    owned: HashSet<ScriptBuf>,
    captured_at: u64,
    preserve_classified: bool,
    transfer_change: Option<TransferChange>,
}
/// A consumed observation, bound to one unchanged context and exact output.
/// Classified protected anchors carry no clean classification authority.
///
/// ```compile_fail
/// let forged = zinc_core::cpfp::VerifiedCpfpAnchor {};
/// ```
pub struct VerifiedCpfpAnchor {
    capture: CpfpAnchorCapture,
}

impl ZincWallet {
    /// Capture the actual pending wallet output and its graph before asynchronous reads.
    pub fn capture_cpfp_anchor(
        &self,
        anchor: OutPoint,
        expected_generation: u64,
    ) -> Result<CpfpAnchorCapture, String> {
        let context = Context::capture(self)?;
        if context.chain != expected_generation {
            return Err("cpfp.anchor_stale".into());
        }
        let (_, height, value) = self
            .collect_utxo_snapshots()
            .into_iter()
            .find(|(op, _, _)| op == &anchor.to_string())
            .ok_or_else(unavailable)?;
        if height.is_some() {
            return Err("cpfp.anchor_no_longer_pending".into());
        }
        let protected = self
            .inscriptions
            .iter()
            .any(|i| i.satpoint.outpoint == anchor)
            || self
                .outpoint_runes
                .get(&anchor)
                .is_some_and(|r| !r.is_empty())
            || self.rare_sat_outpoints.contains_key(&anchor);
        let preserve_classified = protected && self.classified_outpoints.contains(&anchor);
        if protected && !preserve_classified {
            return Err("cpfp.anchor_protected".into());
        }
        let mut graph = BTreeMap::new();
        let mut owned = HashSet::new();
        let mut queue = vec![(anchor.txid, 0usize)];
        let mut bytes = 0usize;
        while let Some((txid, depth)) = queue.pop() {
            if graph.contains_key(&txid) {
                continue;
            }
            if graph.len() == MAX_TRANSACTIONS || depth > MAX_DEPTH {
                return Err(limit());
            }
            let entry = self
                .vault_wallet
                .get_tx(txid)
                .or_else(|| self.payment_wallet.as_ref().and_then(|w| w.get_tx(txid)))
                .ok_or_else(unavailable)?;
            let confirmed = matches!(
                entry.chain_position,
                bdk_chain::ChainPosition::Confirmed { .. }
            );
            let tx = entry.tx_node.tx.as_ref();
            if tx.compute_txid() != txid {
                return Err(unavailable());
            }
            bytes = bytes
                .checked_add(tx.total_size())
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(limit)?;
            check_body(tx)?;
            for output in &tx.output {
                if self.owns_output_script(&output.script_pubkey) {
                    owned.insert(output.script_pubkey.clone());
                }
            }
            if !confirmed {
                for input in &tx.input {
                    if let Some(parent) = self
                        .vault_wallet
                        .get_tx(input.previous_output.txid)
                        .or_else(|| {
                            self.payment_wallet
                                .as_ref()
                                .and_then(|w| w.get_tx(input.previous_output.txid))
                        })
                    {
                        let output = parent
                            .tx_node
                            .tx
                            .output
                            .get(input.previous_output.vout as usize)
                            .ok_or_else(unavailable)?;
                        if self.owns_output_script(&output.script_pubkey) {
                            queue.push((input.previous_output.txid, depth + 1));
                        }
                    }
                }
            }
            graph.insert(
                txid,
                GraphTx {
                    tx: tx.clone(),
                    confirmed,
                },
            );
        }
        Ok(CpfpAnchorCapture {
            context,
            anchor,
            value,
            network: self.network(),
            graph,
            owned,
            captured_at: wasm_now_secs(),
            preserve_classified,
            transfer_change: None,
        })
    }
    /// Only a Core-resolved clean proof can lift the unknown placeholder.
    /// An already-classified protected anchor remains protected for final signing.
    pub fn apply_verified_cpfp_anchor(&mut self, proof: VerifiedCpfpAnchor) -> Result<(), String> {
        let capture = proof.capture;
        if Context::capture(self)? != capture.context
            || !capture.is_fresh()
            || !self.collect_utxo_snapshots().iter().any(|(op, h, v)| {
                op == &capture.anchor.to_string() && h.is_none() && *v == capture.value
            })
        {
            return Err("cpfp.anchor_stale".into());
        }
        if capture.preserve_classified {
            // This is deliberately not a clean-output certificate. Keep asset
            // protection intact; the exact final PSBT must preserve those assets.
            return if self.classified_outpoints.contains(&capture.anchor) {
                Ok(())
            } else {
                Err("cpfp.anchor_stale".into())
            };
        }
        if self
            .inscriptions
            .iter()
            .any(|i| i.satpoint.outpoint == capture.anchor)
            || self
                .outpoint_runes
                .get(&capture.anchor)
                .is_some_and(|r| !r.is_empty())
            || self.rare_sat_outpoints.contains_key(&capture.anchor)
        {
            return Err("cpfp.anchor_protected".into());
        }
        let classified = self.classified_outpoints.insert(capture.anchor);
        let protected = self.inscribed_utxos.remove(&capture.anchor);
        if classified || protected {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
        Ok(())
    }
}
pub(crate) fn check_body(tx: &Transaction) -> Result<(), String> {
    if tx.total_size() > MAX_BODY
        || tx.input.is_empty()
        || tx.output.is_empty()
        || tx.input.len() > MAX_IO
        || tx.output.len() > MAX_IO
    {
        return Err(limit());
    }
    tx.output
        .iter()
        .try_fold(0u64, |sum, o| {
            sum.checked_add(o.value.to_sat())
                .filter(|sum| *sum <= bitcoin::Amount::MAX_MONEY.to_sat())
        })
        .ok_or_else(unavailable)?;
    Ok(())
}
#[cfg(feature = "network")]
pub(crate) async fn json_read<T: DeserializeOwned>(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    path: &str,
) -> Result<T, String> {
    let bytes = chain
        .get_bounded_bytes(path, 16 * 1024)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    serde_json::from_slice(&bytes).map_err(|_| unavailable())
}
#[cfg(feature = "network")]
pub(crate) async fn text_read(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    path: &str,
) -> Result<String, String> {
    let bytes = chain
        .get_bounded_bytes(path, 128)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    String::from_utf8(bytes).map_err(|_| unavailable())
}
impl CpfpAnchorCapture {
    fn is_fresh(&self) -> bool {
        let now = wasm_now_secs();
        self.captured_at <= now && now - self.captured_at <= LIFETIME
    }
    /// Resolve configured chain and indexer observations without holding a wallet lock.
    #[cfg(feature = "network")]
    pub async fn resolve(
        self,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<VerifiedCpfpAnchor, String> {
        use esplora_client::Sleeper;
        let timeout = Box::pin(SyncSleeper::sleep(std::time::Duration::from_secs(LIFETIME)));
        match futures_util::future::select(
            Box::pin(self.resolve_inner(ord_url, esplora_url)),
            timeout,
        )
        .await
        {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err("cpfp.anchor_stale".into()),
        }
    }
    #[cfg(feature = "network")]
    async fn resolve_inner(
        self,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<VerifiedCpfpAnchor, String> {
        let chain = configured_esplora_client(esplora_url).map_err(|_| unavailable())?;
        let ord = crate::ordinals::OrdClient::new(ord_url.to_owned());
        let height: u32 = text_read(&chain, "/blocks/tip/height")
            .await?
            .trim()
            .parse()
            .map_err(|_| unavailable())?;
        let tip = text_read(&chain, &format!("/block-height/{}", self.context.height)).await?;
        if height < self.context.height
            || height > self.context.height.saturating_add(2)
            || tip.trim() != self.context.tip.to_string()
            || text_read(&chain, "/block-height/0").await?.trim()
                != bitcoin::blockdata::constants::genesis_block(self.network)
                    .block_hash()
                    .to_string()
        {
            return Err("cpfp.anchor_stale".into());
        }
        let ord_height = ord
            .get_bounded_cpfp_height()
            .await
            .map_err(|_| unavailable())?;
        if ord_height < height {
            return Err(unavailable());
        }
        if self.preserve_classified {
            if json_read::<esplora_client::TxStatus>(
                &chain,
                &format!("/tx/{}/status", self.anchor.txid),
            )
            .await?
            .confirmed
            {
                return Err("cpfp.anchor_no_longer_pending".into());
            }
            return Ok(VerifiedCpfpAnchor { capture: self });
        }
        let mut parents: BTreeMap<Txid, Transaction> = self
            .graph
            .iter()
            .map(|(id, g)| (*id, g.tx.clone()))
            .collect();
        let mut bytes: usize = parents.values().map(Transaction::total_size).sum();
        let mut queue = vec![(self.anchor, Vec::<Txid>::new())];
        let mut seen = HashSet::new();
        let mut roots = BTreeMap::new();
        let mut transfer_roots = BTreeMap::new();
        let mut spends = BTreeMap::new();
        let mut ancestors = HashSet::new();
        let mut vbytes = 0usize;
        while let Some((outpoint, path)) = queue.pop() {
            if path.contains(&outpoint.txid) {
                return Err(unavailable());
            }
            let depth = path.len();
            if !self.is_fresh() {
                return Err("cpfp.anchor_stale".into());
            }
            if depth > MAX_DEPTH {
                return Err(limit());
            }
            if !seen.insert(outpoint) {
                continue;
            }
            let node = self.graph.get(&outpoint.txid).ok_or_else(unavailable)?;
            if node.confirmed {
                return Err(unavailable());
            }
            let tx = &node.tx;
            let status: esplora_client::TxStatus =
                json_read(&chain, &format!("/tx/{}/status", outpoint.txid)).await?;
            if status.confirmed {
                return Err("cpfp.anchor_no_longer_pending".into());
            }
            if ancestors.insert(outpoint.txid) {
                if ancestors.len() > MAX_ANCESTORS {
                    return Err(limit());
                }
                vbytes = vbytes
                    .checked_add(tx.vsize())
                    .filter(|n| *n <= MAX_VBYTES)
                    .ok_or_else(limit)?;
            }
            let output = tx
                .output
                .get(outpoint.vout as usize)
                .ok_or_else(unavailable)?;
            if !self.owned.contains(&output.script_pubkey) {
                return Err("cpfp.anchor_foreign_sats".into());
            }
            if self.transfer_change != Some(TransferChange::Rune)
                && tx
                    .output
                    .iter()
                    .any(|o| o.script_pubkey.as_bytes().starts_with(&[0x6a, 0x5d]))
            {
                return Err("cpfp.anchor_rune_route".into());
            }
            let mut prevouts = Vec::with_capacity(tx.input.len());
            for (index, input) in tx.input.iter().enumerate() {
                let op = input.previous_output;
                if let Some(old) = spends.insert(op, (outpoint.txid, index)) {
                    if old != (outpoint.txid, index) {
                        return Err(unavailable());
                    }
                }
                if !parents.contains_key(&op.txid) {
                    if parents.len() >= MAX_TRANSACTIONS {
                        return Err(limit());
                    }
                    let remaining = MAX_BYTES.checked_sub(bytes).ok_or_else(limit)?;
                    let raw = chain
                        .get_bounded_bytes(&format!("/tx/{}/raw", op.txid), MAX_BODY.min(remaining))
                        .await
                        .map_err(|_| unavailable())?
                        .ok_or_else(unavailable)?;
                    bytes = bytes
                        .checked_add(raw.len())
                        .filter(|n| *n <= MAX_BYTES)
                        .ok_or_else(limit)?;
                    let parent = authenticate_parent(&raw, op.txid)?;
                    parents.insert(op.txid, parent);
                }
                let prevout = parents[&op.txid]
                    .output
                    .get(op.vout as usize)
                    .ok_or_else(unavailable)?
                    .clone();
                let spend: esplora_client::OutputStatus =
                    json_read(&chain, &format!("/tx/{}/outspend/{}", op.txid, op.vout)).await?;
                if !spend.spent
                    || spend.txid != Some(outpoint.txid)
                    || spend.vin != Some(index as u64)
                {
                    return Err(unavailable());
                }
                prevouts.push(prevout);
            }
            let intervals = required_clean_inputs(tx, &prevouts, outpoint.vout as usize)?;
            if intervals
                .iter()
                .any(|i| !self.owned.contains(&prevouts[*i].script_pubkey))
            {
                return Err("cpfp.anchor_foreign_sats".into());
            }
            let foreign = prevouts
                .iter()
                .any(|o| !self.owned.contains(&o.script_pubkey));
            if foreign
                && tx
                    .output
                    .iter()
                    .position(|o| !o.script_pubkey.is_op_return())
                    == Some(outpoint.vout as usize)
            {
                return Err("cpfp.anchor_rune_route".into());
            }
            for (index, (input, prevout)) in tx.input.iter().zip(&prevouts).enumerate() {
                if self.owned.contains(&prevout.script_pubkey) {
                    own_witness(tx, index, &prevouts)?;
                } else {
                    foreign_witness(input, prevout)?;
                }
                if self.transfer_change.is_none() && !intervals.contains(&index) {
                    continue;
                }
                if !self.owned.contains(&prevout.script_pubkey) {
                    return Err("cpfp.anchor_foreign_sats".into());
                }
                let op = input.previous_output;
                let status: esplora_client::TxStatus =
                    json_read(&chain, &format!("/tx/{}/status", op.txid)).await?;
                if status.confirmed {
                    let h = status.block_height.ok_or_else(unavailable)?;
                    if h > height
                        || h > ord_height
                        || status.block_hash.is_none()
                        || text_read(&chain, &format!("/block-height/{h}"))
                            .await?
                            .trim()
                            != status.block_hash.ok_or_else(unavailable)?.to_string()
                    {
                        return Err(unavailable());
                    }
                    if self.transfer_change.is_some() {
                        if !self.graph.get(&op.txid).is_some_and(|node| node.confirmed) {
                            return Err(unavailable());
                        }
                        transfer_roots.insert(op, prevout.clone());
                    }
                    if intervals.contains(&index) {
                        roots.insert(op, prevout.clone());
                    }
                    if roots.len() > MAX_ROOTS {
                        return Err(limit());
                    }
                } else {
                    match self.transfer_change {
                        Some(TransferChange::Rune) => return Err("cpfp.anchor_rune_route".into()),
                        Some(TransferChange::Inscription) => return Err(unavailable()),
                        None => {}
                    }
                    let mut next = path.clone();
                    next.push(outpoint.txid);
                    queue.push((op, next));
                }
            }
        }
        if !ord
            .verify_clean_cpfp_roots(&roots, self.network)
            .await
            .map_err(|_| unavailable())?
        {
            return Err("cpfp.anchor_protected".into());
        }
        if self.transfer_change.is_some() {
            transfer_change::verify(&self, &transfer_roots, &roots, &chain, ord_url).await?;
        }
        if !self.is_fresh()
            || text_read(&chain, "/blocks/tip/height").await?.trim() != height.to_string()
            || text_read(&chain, &format!("/block-height/{}", self.context.height))
                .await?
                .trim()
                != tip.trim()
            || json_read::<esplora_client::TxStatus>(
                &chain,
                &format!("/tx/{}/status", self.anchor.txid),
            )
            .await?
            .confirmed
        {
            return Err("cpfp.anchor_stale".into());
        }
        Ok(VerifiedCpfpAnchor { capture: self })
    }
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) fn authenticate_parent(raw: &[u8], expected: Txid) -> Result<Transaction, String> {
    if raw.len() > MAX_BODY {
        return Err(limit());
    }
    let parent: Transaction = bitcoin::consensus::deserialize(raw).map_err(|_| unavailable())?;
    if parent.compute_txid() != expected {
        return Err(unavailable());
    }
    check_body(&parent)?;
    Ok(parent)
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
fn required_clean_inputs(
    tx: &Transaction,
    prevouts: &[TxOut],
    vout: usize,
) -> Result<BTreeSet<usize>, String> {
    let mut inputs = source_intervals(tx, prevouts, vout)?;
    // Runes use the first eligible output independently of FIFO sat intervals.
    // Prove every own input clean there, not merely its contributing sat slice.
    if tx
        .output
        .iter()
        .position(|o| !o.script_pubkey.is_op_return())
        == Some(vout)
    {
        inputs.extend(0..prevouts.len());
    }
    Ok(inputs)
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) fn source_intervals(
    tx: &Transaction,
    prevouts: &[TxOut],
    vout: usize,
) -> Result<BTreeSet<usize>, String> {
    if tx.input.len() != prevouts.len() || vout >= tx.output.len() {
        return Err(unavailable());
    }
    let outputs = tx
        .output
        .iter()
        .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
        .ok_or_else(unavailable)?;
    let inputs = prevouts
        .iter()
        .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
        .ok_or_else(unavailable)?;
    if outputs > inputs || inputs > bitcoin::Amount::MAX_MONEY.to_sat() {
        return Err(unavailable());
    }
    let lo = tx.output[..vout]
        .iter()
        .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
        .ok_or_else(unavailable)?;
    let hi = lo
        .checked_add(tx.output[vout].value.to_sat())
        .ok_or_else(unavailable)?;
    if lo == hi {
        return Err(unavailable());
    }
    let mut start = 0u64;
    let mut result = BTreeSet::new();
    for (i, o) in prevouts.iter().enumerate() {
        let end = start
            .checked_add(o.value.to_sat())
            .ok_or_else(unavailable)?;
        if start < hi && end > lo {
            result.insert(i);
        }
        start = end;
    }
    Ok(result)
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) fn has_envelope(script: &bitcoin::Script) -> bool {
    use bitcoin::script::Instruction;
    let mut state = 0;
    for item in script.instructions() {
        match item {
            Ok(Instruction::PushBytes(p)) if p.is_empty() => state = 1,
            Ok(Instruction::Op(op)) if state == 1 && op == bitcoin::opcodes::all::OP_IF => {
                state = 2;
            }
            Ok(Instruction::PushBytes(p)) if state == 2 && p.as_bytes() == b"ord" => return true,
            Ok(_) => state = 0,
            Err(_) => return false,
        }
    }
    false
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) fn foreign_witness(input: &bitcoin::TxIn, prevout: &TxOut) -> Result<(), String> {
    let script = &prevout.script_pubkey;
    if script.is_p2pkh() || script.is_p2pk() {
        return if input.witness.is_empty() {
            Ok(())
        } else {
            Err(witness_refusal())
        };
    }
    if script.is_p2sh() && input.witness.is_empty() {
        let instructions = input
            .script_sig
            .instructions()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| witness_refusal())?;
        if let Some(bitcoin::script::Instruction::PushBytes(bytes)) = instructions.last() {
            let redeem = bitcoin::Script::from_bytes(bytes.as_bytes());
            if redeem.to_p2sh() == *script && !redeem.is_witness_program() {
                return Ok(());
            }
        }
    }
    if !script.is_p2tr() {
        return Err(witness_refusal());
    }
    let stack = input.witness.to_vec();
    let end = stack.len().saturating_sub(usize::from(
        stack.last().is_some_and(|v| v.first() == Some(&0x50)),
    ));
    if end < 2 {
        return Err(witness_refusal());
    }
    let control =
        bitcoin::taproot::ControlBlock::decode(&stack[end - 1]).map_err(|_| witness_refusal())?;
    let leaf = bitcoin::Script::from_bytes(&stack[end - 2]);
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
        .map_err(|_| witness_refusal())?;
    if !control.merkle_branch.is_empty()
        || control.leaf_version != bitcoin::taproot::LeafVersion::TapScript
        || !control.verify_taproot_commitment(
            &bitcoin::secp256k1::Secp256k1::verification_only(),
            key,
            leaf,
        )
        || has_envelope(leaf)
    {
        return Err(witness_refusal());
    }
    Ok(())
}
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub(crate) fn own_witness(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<(), String> {
    use bitcoin::sighash::{Prevouts, SighashCache};
    let input = &tx.input[index];
    let prevout = &prevouts[index];
    let script = &prevout.script_pubkey;
    let stack = input.witness.to_vec();
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    if script.is_p2pkh() {
        // Legacy scriptSig is txid-bound; no alternative witness is valid.
        // Still authenticate the actual wallet ALL signature, not just its address.
        if !input.witness.is_empty() {
            return Err(witness_refusal());
        }
        let pushes = input
            .script_sig
            .instructions_minimal()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| witness_refusal())?;
        let [bitcoin::script::Instruction::PushBytes(sig), bitcoin::script::Instruction::PushBytes(key)] =
            pushes.as_slice()
        else {
            return Err(witness_refusal());
        };
        let key = bitcoin::PublicKey::from_slice(key.as_bytes()).map_err(|_| witness_refusal())?;
        if ScriptBuf::new_p2pkh(&key.pubkey_hash()) != *script {
            return Err(witness_refusal());
        }
        let sig =
            bitcoin::ecdsa::Signature::from_slice(sig.as_bytes()).map_err(|_| witness_refusal())?;
        if sig.sighash_type != bitcoin::EcdsaSighashType::All {
            return Err(witness_refusal());
        }
        let hash = SighashCache::new(tx)
            .legacy_signature_hash(index, script, sig.sighash_type.to_u32())
            .map_err(|_| witness_refusal())?;
        let mut signature = sig.signature;
        signature.normalize_s();
        return secp
            .verify_ecdsa(
                &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                &signature,
                &key.inner,
            )
            .map_err(|_| witness_refusal());
    }
    if script.is_p2tr() && stack.len() == 1 {
        if !input.script_sig.is_empty() {
            return Err(witness_refusal());
        }
        let sig =
            bitcoin::taproot::Signature::from_slice(&stack[0]).map_err(|_| witness_refusal())?;
        if !matches!(
            sig.sighash_type,
            bitcoin::TapSighashType::Default | bitcoin::TapSighashType::All
        ) {
            return Err(witness_refusal());
        }
        let hash = SighashCache::new(tx)
            .taproot_key_spend_signature_hash(index, &Prevouts::All(prevouts), sig.sighash_type)
            .map_err(|_| witness_refusal())?;
        let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&script.as_bytes()[2..])
            .map_err(|_| witness_refusal())?;
        return secp
            .verify_schnorr(
                &sig.signature,
                &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
                &key,
            )
            .map_err(|_| witness_refusal());
    }
    if stack.len() != 2 {
        return Err(witness_refusal());
    }
    let key = bitcoin::PublicKey::from_slice(&stack[1]).map_err(|_| witness_refusal())?;
    let redeem = ScriptBuf::new_p2wpkh(&key.wpubkey_hash().map_err(|_| witness_refusal())?);
    let nested = script.is_p2sh() && redeem.to_p2sh() == *script;
    if *script != redeem && !nested {
        return Err(witness_refusal());
    }
    let expected_script_sig = if nested {
        bitcoin::script::Builder::new()
            .push_slice(
                bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec())
                    .map_err(|_| witness_refusal())?,
            )
            .into_script()
    } else {
        ScriptBuf::new()
    };
    if input.script_sig != expected_script_sig {
        return Err(witness_refusal());
    }
    let sig = bitcoin::ecdsa::Signature::from_slice(&stack[0]).map_err(|_| witness_refusal())?;
    if sig.sighash_type != bitcoin::EcdsaSighashType::All {
        return Err(witness_refusal());
    }
    let hash = SighashCache::new(tx)
        .p2wpkh_signature_hash(index, &redeem, prevout.value, sig.sighash_type)
        .map_err(|_| witness_refusal())?;
    let mut normalized = sig.signature;
    normalized.normalize_s();
    secp.verify_ecdsa(
        &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
        &normalized,
        &key.inner,
    )
    .map_err(|_| witness_refusal())?;
    // Without the private key, ECDSA's S -> n-S malleation must not introduce
    // an Ord envelope. Check both encodings, not only the observed signature.
    let mut compact = normalized.serialize_compact();
    // Use the curve library for modular negation of the public S scalar.
    let opposite_s = bitcoin::secp256k1::SecretKey::from_slice(&compact[32..])
        .map_err(|_| witness_refusal())?
        .negate()
        .secret_bytes();
    compact[32..].copy_from_slice(&opposite_s);
    let opposite = bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact)
        .map_err(|_| witness_refusal())?;
    for signature in [normalized, opposite] {
        let mut bytes = signature.serialize_der().to_vec();
        bytes.push(1);
        if has_envelope(bitcoin::Script::from_bytes(&bytes)) {
            return Err(witness_refusal());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
