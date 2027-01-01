//! Operation-local, bounded ancestry evidence. It proves committed sat movement,
//! never the absence of envelopes in alternative unconfirmed witnesses.
#[cfg(all(test, not(target_arch = "wasm32"), feature = "network"))]
mod network_tests;
#[cfg(feature = "network")]
use crate::builder::{wasm_now_secs, SyncSleeper};
#[cfg(feature = "network")]
use bitcoin::{OutPoint, Transaction, TxOut, Txid};
#[cfg(feature = "network")]
use serde::de::DeserializeOwned;
#[cfg(feature = "network")]
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[cfg(feature = "network")]
const ANCESTRY_FETCH_CONCURRENCY: usize = 8;

/// Fetch outspend status for a wave of outpoints, batching via
/// `GET /txs/outspends?txids=...` (up to 50 txids/request) when `use_batch` is
/// enabled and falling back to concurrent per-outpoint reads for any missing or
/// unbatched entry.
#[cfg(feature = "network")]
pub(crate) async fn fetch_outspends_wave(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    ops: &[OutPoint],
    use_batch: bool,
) -> HashMap<OutPoint, Result<Option<esplora_client::OutputStatus>>> {
    use futures_util::{stream, StreamExt};

    let mut results: HashMap<OutPoint, Result<Option<esplora_client::OutputStatus>>> =
        HashMap::with_capacity(ops.len());
    if ops.is_empty() {
        return results;
    }

    if use_batch {
        let mut unique_txids: Vec<Txid> = Vec::new();
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        for op in ops {
            if seen.insert(op.txid) {
                unique_txids.push(op.txid);
            }
        }
        if unique_txids.len() >= 2 {
            let chunks: Vec<Vec<Txid>> = unique_txids
                .chunks(esplora_client::MAX_OUTSPENDS_BATCH_IDS)
                .map(<[Txid]>::to_vec)
                .collect();
            let batch_results = stream::iter(chunks.into_iter().map(|chunk| async move {
                let res = chain.get_outspends_batch(&chunk).await;
                (chunk, res)
            }))
            .buffer_unordered(4)
            .collect::<Vec<_>>()
            .await;

            let mut by_txid: HashMap<Txid, Vec<esplora_client::OutputStatus>> = HashMap::new();
            for (chunk, res) in batch_results {
                if let Ok(lists) = res {
                    if lists.len() == chunk.len() {
                        for (txid, list) in chunk.into_iter().zip(lists) {
                            by_txid.insert(txid, list);
                        }
                    }
                }
            }
            for &op in ops {
                if let Some(status) = by_txid
                    .get(&op.txid)
                    .and_then(|list| list.get(op.vout as usize))
                {
                    results.insert(op, Ok(Some(status.clone())));
                }
            }
        }
    }

    let remaining: Vec<OutPoint> = ops
        .iter()
        .copied()
        .filter(|op| !results.contains_key(op))
        .collect();
    if !remaining.is_empty() {
        let single_results = stream::iter(remaining.into_iter().map(|op| async move {
            let observed = json_optional::<esplora_client::OutputStatus>(
                chain,
                &format!("/tx/{}/outspend/{}", op.txid, op.vout),
            )
            .await;
            (op, observed)
        }))
        .buffer_unordered(ANCESTRY_FETCH_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
        for (op, observed) in single_results {
            results.insert(op, observed);
        }
    }

    results
}

pub(crate) const MAX_BODY: usize = 400_000;
#[cfg(feature = "network")]
const MAX_BYTES: usize = 4 * 1024 * 1024;
#[cfg(feature = "network")]
const MAX_ANCESTORS: usize = 25;
#[cfg(feature = "network")]
const MAX_ROOTS: usize = 64;
const MAX_IO: usize = 2500;
#[cfg(feature = "network")]
const MAX_VBYTES: usize = 101_000;
#[cfg(feature = "network")]
const MAX_LIFETIME: u64 = 120;
#[cfg(feature = "network")]
pub(crate) const MAX_ANCESTOR_RUNE_IDS: usize = 128;
pub(crate) const MAX_ANCESTOR_RUNE_EDICTS: usize = 256;
#[cfg(feature = "network")]
pub(crate) const MAX_ANCESTOR_RUNE_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure(pub &'static str);
type Result<T> = std::result::Result<T, Failure>;

/// A new block can precede its asset index briefly. Retry only this read-only
/// readiness gate, before collecting any signing evidence. No stale facts or
/// signatures are reused, and the caller's read lease still cancels the future.
#[cfg(feature = "network")]
pub(crate) async fn indexed_chain_tip(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    ord: &crate::ordinals::OrdClient,
    captured_height: u32,
) -> Result<(u32, u32)> {
    use esplora_client::Sleeper;
    wait_for_asset_index(
        || async {
            let (chain_res, ord_res) =
                futures_util::future::join(height(chain), ord.get_bounded_cpfp_height()).await;
            let chain_height = chain_res?;
            // An obsolete wallet must refresh rather than wait for an index
            // against a chain snapshot it cannot authorize in the first place.
            if chain_height < captured_height || chain_height > captured_height.saturating_add(2) {
                return Err(Failure("review_stale"));
            }
            let indexed = ord_res.map_err(|_| Failure("indexer_unavailable"))?;
            Ok((chain_height, indexed))
        },
        SyncSleeper::sleep,
    )
    .await
}
#[cfg(feature = "network")]
async fn wait_for_asset_index<Read, ReadFuture, Wait, WaitFuture>(
    mut read: Read,
    mut wait: Wait,
) -> Result<(u32, u32)>
where
    Read: FnMut() -> ReadFuture,
    ReadFuture: std::future::Future<Output = Result<(u32, u32)>>,
    Wait: FnMut(std::time::Duration) -> WaitFuture,
    WaitFuture: std::future::Future<Output = ()>,
{
    for delay in [Some(500), Some(1000), Some(2000), Some(4000), None] {
        let (chain, indexed) = read().await?;
        if indexed >= chain {
            return Ok((chain, indexed));
        }
        let Some(milliseconds) = delay else {
            return Err(Failure("indexer_stale"));
        };
        wait(std::time::Duration::from_millis(milliseconds)).await;
    }
    unreachable!()
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "network"))]
mod readiness_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    #[tokio::test]
    async fn transient_index_lag_rechecks_both_heights_before_proceeding() {
        let reads = Cell::new(0);
        let delays = RefCell::new(Vec::new());
        let pairs = [(100, 99), (101, 100), (101, 101)];
        let result = wait_for_asset_index(
            || {
                let pair = pairs[reads.get()];
                reads.set(reads.get() + 1);
                std::future::ready(Ok(pair))
            },
            |duration| {
                delays.borrow_mut().push(duration.as_millis());
                std::future::ready(())
            },
        )
        .await;
        assert_eq!(result, Ok((101, 101)));
        assert_eq!(*delays.borrow(), [500, 1000]);
    }
    #[tokio::test]
    async fn persistent_lag_is_bounded_and_backend_failure_is_not_retried() {
        for unavailable in [false, true] {
            let reads = Cell::new(0);
            let delays = Cell::new(0);
            let result = wait_for_asset_index(
                || {
                    reads.set(reads.get() + 1);
                    std::future::ready(if unavailable {
                        Err(Failure("indexer_unavailable"))
                    } else {
                        Ok((100, 99))
                    })
                },
                |_| {
                    delays.set(delays.get() + 1);
                    std::future::ready(())
                },
            )
            .await;
            assert_eq!(
                result,
                Err(Failure(if unavailable {
                    "indexer_unavailable"
                } else {
                    "indexer_stale"
                }))
            );
            assert_eq!(reads.get(), if unavailable { 1 } else { 5 });
            assert_eq!(delays.get(), if unavailable { 0 } else { 4 });
        }
    }
}
fn unavailable() -> Failure {
    Failure("parent_unavailable")
}
fn inconsistent() -> Failure {
    Failure("evidence_inconsistent")
}
fn limit() -> Failure {
    Failure("parent_resource_limit")
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if n > bytes.len() {
        return Err(unavailable());
    }
    let (head, tail) = bytes.split_at(n);
    *bytes = tail;
    Ok(head)
}
fn count(bytes: &mut &[u8]) -> Result<usize> {
    let n: bitcoin::VarInt = bitcoin::consensus::deserialize_partial(bytes)
        .map(|(value, used)| {
            *bytes = &bytes[used..];
            value
        })
        .map_err(|_| unavailable())?;
    usize::try_from(n.0).map_err(|_| limit())
}
fn script(bytes: &mut &[u8]) -> Result<()> {
    let n = count(bytes)?;
    take(bytes, n)?;
    Ok(())
}
/// Check transported vector counts before the Bitcoin decoder allocates them.
fn transaction_shape(raw: &[u8]) -> Result<(usize, usize)> {
    if raw.len() > MAX_BODY {
        return Err(limit());
    }
    let mut bytes = raw;
    take(&mut bytes, 4)?;
    let mut inputs = count(&mut bytes)?;
    let witness = inputs == 0;
    if witness {
        if take(&mut bytes, 1)? != [1] {
            return Err(unavailable());
        }
        inputs = count(&mut bytes)?;
    }
    if inputs == 0 || inputs > MAX_IO {
        return Err(limit());
    }
    for _ in 0..inputs {
        take(&mut bytes, 36)?;
        script(&mut bytes)?;
        take(&mut bytes, 4)?;
    }
    let outputs = count(&mut bytes)?;
    if outputs == 0 || outputs > MAX_IO {
        return Err(limit());
    }
    for _ in 0..outputs {
        take(&mut bytes, 8)?;
        script(&mut bytes)?;
    }
    if witness {
        for _ in 0..inputs {
            let items = count(&mut bytes)?;
            if items > MAX_IO {
                return Err(limit());
            }
            for _ in 0..items {
                script(&mut bytes)?;
            }
        }
    }
    take(&mut bytes, 4)?;
    if !bytes.is_empty() {
        return Err(unavailable());
    }
    Ok((inputs, outputs))
}
fn precheck_body(raw: &[u8]) -> Result<()> {
    transaction_shape(raw).map(|_| ())
}
/// Inspect embedded parent vector counts before PSBT deserialization can allocate
/// Bitcoin input/witness vectors. Output map key 0 is a script, not a parent.
pub(crate) fn precheck_psbt(raw: &[u8]) -> Result<()> {
    let mut bytes = raw;
    if take(&mut bytes, 5)? != b"psbt\xff" {
        return Err(unavailable());
    }
    let mut shape = None;
    loop {
        let n = count(&mut bytes)?;
        if n == 0 {
            break;
        }
        let key = take(&mut bytes, n)?;
        let n = count(&mut bytes)?;
        let value = take(&mut bytes, n)?;
        if key == [0] {
            if shape.is_some() {
                return Err(inconsistent());
            }
            shape = Some(transaction_shape(value)?);
        }
    }
    let (inputs, outputs) = shape.ok_or_else(unavailable)?;
    if inputs > 256 || outputs > 256 {
        return Err(limit());
    }
    for map in 0..inputs + outputs {
        loop {
            let n = count(&mut bytes)?;
            if n == 0 {
                break;
            }
            let key = take(&mut bytes, n)?;
            let n = count(&mut bytes)?;
            let value = take(&mut bytes, n)?;
            if map < inputs && key == [0] {
                precheck_body(value)?;
            }
        }
    }
    // Preserve the existing PSBT trailing-data finding. Parent transaction
    // bodies themselves remain exact and reject suffix bytes.
    Ok(())
}

/// Owned only by the resolver. Neither sidecar fields nor PSBT parents confer
/// asset classification; hash validation happens before any graph use.
#[cfg(feature = "network")]
pub(crate) struct SuppliedParents {
    bodies: BTreeMap<Txid, Vec<u8>>,
    required: BTreeSet<Txid>,
}
#[cfg(feature = "network")]
impl SuppliedParents {
    pub fn collect(
        psbt: &bitcoin::Psbt,
        sidecar: Option<&crate::psbt_batch::ParentEvidenceV1>,
    ) -> Result<Self> {
        let mut supplied = Self {
            bodies: BTreeMap::new(),
            required: BTreeSet::new(),
        };
        let mut insert = |id: Txid, raw: Vec<u8>| -> Result<()> {
            authenticate(&raw, id)?;
            if let Some(old) = supplied.bodies.get(&id) {
                if old != &raw {
                    return Err(inconsistent());
                }
            } else {
                supplied.bodies.insert(id, raw);
            }
            Ok(())
        };
        for (input, unsigned) in psbt.inputs.iter().zip(&psbt.unsigned_tx.input) {
            if let Some(parent) = &input.non_witness_utxo {
                insert(
                    unsigned.previous_output.txid,
                    bitcoin::consensus::serialize(parent),
                )?;
            }
        }
        if let Some(sidecar) = sidecar {
            sidecar.validate().map_err(|_| limit())?;
            for parent in &sidecar.transactions {
                let id = parent.txid.parse().map_err(|_| inconsistent())?;
                let raw = hex::decode(&parent.raw_tx_hex).map_err(|_| inconsistent())?;
                insert(id, raw)?;
                supplied.required.insert(id);
            }
        }
        Ok(supplied)
    }
}
#[cfg(feature = "network")]
fn authenticate(raw: &[u8], expected: Txid) -> Result<Transaction> {
    precheck_body(raw)?;
    let tx: Transaction = bitcoin::consensus::deserialize(raw).map_err(|_| unavailable())?;
    if tx.compute_txid() != expected {
        return Err(Failure("parent_identity_mismatch"));
    }
    checked_sum(tx.output.iter().map(|o| o.value.to_sat()))?;
    Ok(tx)
}
#[cfg(feature = "network")]
fn checked_sum(values: impl IntoIterator<Item = u64>) -> Result<u64> {
    values.into_iter().try_fold(0u64, |sum, n| {
        sum.checked_add(n)
            .filter(|sum| *sum <= bitcoin::Amount::MAX_MONEY.to_sat())
            .ok_or_else(inconsistent)
    })
}
#[cfg(feature = "network")]
async fn json_optional<T: DeserializeOwned>(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    path: &str,
) -> Result<Option<T>> {
    let raw = chain
        .get_bounded_bytes(path, 16 * 1024)
        .await
        .map_err(|error| {
            if matches!(error, esplora_client::Error::InvalidResponse) {
                limit()
            } else {
                Failure("backend_unavailable")
            }
        })?;
    raw.map(|bytes| serde_json::from_slice(&bytes).map_err(|_| inconsistent()))
        .transpose()
}
#[cfg(feature = "network")]
async fn json<T: DeserializeOwned>(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    path: &str,
) -> Result<T> {
    json_optional(chain, path).await?.ok_or_else(unavailable)
}

#[cfg(feature = "network")]
pub(crate) async fn height(chain: &esplora_client::AsyncClient<SyncSleeper>) -> Result<u32> {
    let bytes = chain
        .get_bounded_bytes("/blocks/tip/height", 128)
        .await
        .map_err(|_| Failure("backend_unavailable"))?
        .ok_or_else(unavailable)?;
    std::str::from_utf8(&bytes)
        .map_err(|_| inconsistent())?
        .trim()
        .parse()
        .map_err(|_| inconsistent())
}
#[cfg(feature = "network")]
pub(crate) async fn block_hash(
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    height: u32,
) -> Result<bitcoin::BlockHash> {
    let bytes = chain
        .get_bounded_bytes(&format!("/block-height/{height}"), 128)
        .await
        .map_err(|_| Failure("backend_unavailable"))?
        .ok_or_else(unavailable)?;
    std::str::from_utf8(&bytes)
        .map_err(|_| inconsistent())?
        .trim()
        .parse()
        .map_err(|_| inconsistent())
}

#[cfg(feature = "network")]
#[derive(Debug)]
pub(crate) struct ResolveFailure {
    pub code: &'static str,
    pub origin: Option<OutPoint>,
}
#[cfg(feature = "network")]
#[derive(Debug)]
pub(crate) struct AncestryEvidence {
    pub transactions: BTreeMap<Txid, Transaction>,
    pub roots: BTreeMap<OutPoint, TxOut>,
    pub unconfirmed: BTreeSet<Txid>,
    confirmed: BTreeSet<Txid>,
    unpublished: BTreeSet<Txid>,
    spends: BTreeMap<OutPoint, (Txid, usize)>,
}
#[cfg(feature = "network")]
impl AncestryEvidence {
    pub(crate) fn from_verified_dag(
        transactions: BTreeMap<Txid, Transaction>,
        roots: BTreeMap<OutPoint, TxOut>,
        unconfirmed: BTreeSet<Txid>,
        confirmed: BTreeSet<Txid>,
        spends: BTreeMap<OutPoint, (Txid, usize)>,
    ) -> Self {
        Self {
            transactions,
            roots,
            unconfirmed,
            confirmed,
            unpublished: BTreeSet::new(),
            spends,
        }
    }

    pub(crate) fn confirmation(&self, txid: &Txid) -> crate::review_facts::InputConfirmationStatus {
        use crate::review_facts::InputConfirmationStatus::{Confirmed, Unconfirmed, Unknown};
        if self.confirmed.contains(txid) {
            Confirmed
        } else if self.unconfirmed.contains(txid) {
            Unconfirmed
        } else {
            Unknown
        }
    }
    /// Display-only direct-parent observations for a limited review. A 404 is
    /// an explicit absence observation at the selected backend (unconfirmed);
    /// transport, malformed status and unverifiable block anchors stay unknown.
    /// These observations never authenticate prevout values or authorize signing.
    pub(crate) async fn observe_direct_confirmations(
        chain: &esplora_client::AsyncClient<SyncSleeper>,
        targets: &BTreeMap<OutPoint, TxOut>,
        chain_height: u32,
    ) -> BTreeMap<Txid, crate::review_facts::InputConfirmationStatus> {
        use crate::review_facts::InputConfirmationStatus::{Confirmed, Unconfirmed, Unknown};
        use futures_util::{stream, StreamExt};
        let ids: BTreeSet<_> = targets.keys().map(|op| op.txid).collect();
        let started = wasm_now_secs();
        stream::iter(ids.into_iter().take(MAX_ROOTS).map(|txid| async move {
            let status = if wasm_now_secs().saturating_sub(started) > MAX_LIFETIME {
                Unknown
            } else {
                match json_optional::<esplora_client::TxStatus>(
                    chain,
                    &format!("/tx/{txid}/status"),
                )
                .await
                {
                    Ok(None) => Unconfirmed,
                    Ok(Some(status))
                        if !status.confirmed
                            && status.block_height.is_none()
                            && status.block_hash.is_none() =>
                    {
                        Unconfirmed
                    }
                    Ok(Some(status)) if status.confirmed => {
                        match (status.block_height, status.block_hash) {
                            (Some(height), Some(hash)) if height <= chain_height => {
                                if block_hash(chain, height).await == Ok(hash) {
                                    Confirmed
                                } else {
                                    Unknown
                                }
                            }
                            _ => Unknown,
                        }
                    }
                    _ => Unknown,
                }
            };
            (txid, status)
        }))
        .buffer_unordered(4)
        .collect()
        .await
    }
    pub async fn resolve(
        chain: &esplora_client::AsyncClient<SyncSleeper>,
        targets: &BTreeMap<OutPoint, TxOut>,
        chain_height: u32,
        ord_height: u32,
        supplied: &SuppliedParents,
    ) -> std::result::Result<Self, ResolveFailure> {
        Self::resolve_with_exempt_required(
            chain,
            targets,
            chain_height,
            ord_height,
            supplied,
            &BTreeSet::new(),
        )
        .await
    }
    pub async fn resolve_with_exempt_required(
        chain: &esplora_client::AsyncClient<SyncSleeper>,
        targets: &BTreeMap<OutPoint, TxOut>,
        chain_height: u32,
        ord_height: u32,
        supplied: &SuppliedParents,
        exempt_required: &BTreeSet<Txid>,
    ) -> std::result::Result<Self, ResolveFailure> {
        let mut origin = None;
        let use_batch_outspends = crate::restore_batch::restore_batch_lookup_supported(chain.url());
        Self::resolve_inner(
            chain,
            targets,
            chain_height,
            ord_height,
            supplied,
            exempt_required,
            use_batch_outspends,
            &mut origin,
        )
        .await
        .map_err(|error| ResolveFailure {
            code: error.0,
            origin,
        })
    }
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)] // Cohesive wave-based concurrent prefetch with deterministic verification.
    async fn resolve_inner(
        chain: &esplora_client::AsyncClient<SyncSleeper>,
        targets: &BTreeMap<OutPoint, TxOut>,
        chain_height: u32,
        ord_height: u32,
        supplied: &SuppliedParents,
        exempt_required: &BTreeSet<Txid>,
        use_batch_outspends: bool,
        failure_origin: &mut Option<OutPoint>,
    ) -> Result<Self> {
        use futures_util::{stream, StreamExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut evidence = Self {
            transactions: BTreeMap::new(),
            roots: BTreeMap::new(),
            unconfirmed: BTreeSet::new(),
            confirmed: BTreeSet::new(),
            unpublished: BTreeSet::new(),
            spends: BTreeMap::new(),
        };
        let started = wasm_now_secs();
        let mut wave: Vec<_> = targets
            .keys()
            .map(|op| (*op, Vec::<Txid>::new(), None::<(Txid, usize)>, *op))
            .collect();
        let mut seen = BTreeSet::new();
        let mut expanded = BTreeSet::new();
        let mut block_hashes: HashMap<u32, bitcoin::BlockHash> = HashMap::new();
        let mut total_bytes = supplied.bodies.values().try_fold(0usize, |sum, b| {
            sum.checked_add(b.len())
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(limit)
        })?;
        let mut pending_vsize = 0usize;

        while !wave.is_empty() {
            let now = wasm_now_secs();
            if now < started || now - started > MAX_LIFETIME {
                *failure_origin = Some(wave[0].3);
                return Err(Failure("review_stale"));
            }

            // Collect unique txids and outpoints eligible for this wave while respecting
            // depth, cycle, and total transaction bounds before issuing network reads.
            let mut txids_to_fetch: Vec<Txid> = Vec::new();
            let mut txids_seen: BTreeSet<Txid> = BTreeSet::new();
            let mut ops_to_fetch: Vec<OutPoint> = Vec::new();
            let mut ops_seen: BTreeSet<OutPoint> = BTreeSet::new();
            for (op, path, _, _) in &wave {
                if path.len() > MAX_ANCESTORS || path.contains(&op.txid) {
                    continue;
                }
                if !evidence.transactions.contains_key(&op.txid)
                    && evidence.transactions.len() + txids_to_fetch.len()
                        < MAX_ANCESTORS + MAX_ROOTS
                    && txids_seen.insert(op.txid)
                {
                    txids_to_fetch.push(op.txid);
                }
                if ops_seen.insert(*op) {
                    ops_to_fetch.push(*op);
                }
            }

            // Only fetch `/tx/{id}/raw` eagerly alongside `/status` when this wave cannot
            // exceed the `MAX_ANCESTORS` unconfirmed ceiling, preserving the guarantee that
            // ancestor 26 is refused before fetching its raw body.
            let can_eager_fetch_raw = evidence
                .unconfirmed
                .len()
                .saturating_add(txids_to_fetch.len())
                <= MAX_ANCESTORS;
            let wave_remaining = MAX_BYTES.saturating_sub(total_bytes);
            let raw_cap = MAX_BODY.min(wave_remaining);
            let wave_bytes = AtomicUsize::new(total_bytes);

            let fetch_raw = |txid: Txid| {
                let wave_bytes = &wave_bytes;
                async move {
                    if wave_bytes.load(Ordering::Relaxed) >= MAX_BYTES {
                        return None;
                    }
                    let res = chain
                        .get_bounded_bytes(&format!("/tx/{txid}/raw"), raw_cap)
                        .await
                        .map_err(|error| {
                            if matches!(error, esplora_client::Error::InvalidResponse) {
                                limit()
                            } else {
                                Failure("backend_unavailable")
                            }
                        });
                    if let Ok(Some(ref bytes)) = res {
                        wave_bytes.fetch_add(bytes.len(), Ordering::Relaxed);
                    }
                    Some(res)
                }
            };

            let mut wave_statuses: HashMap<Txid, Result<Option<esplora_client::TxStatus>>> =
                HashMap::new();
            let mut wave_raws: HashMap<Txid, Result<Option<Vec<u8>>>> = HashMap::new();
            let mut wave_outspends: HashMap<
                OutPoint,
                Result<Option<esplora_client::OutputStatus>>,
            > = HashMap::new();

            if can_eager_fetch_raw {
                let tx_fetches =
                    stream::iter(txids_to_fetch.iter().copied().map(|txid| async move {
                        let (status, raw) = futures_util::future::join(
                            json_optional::<esplora_client::TxStatus>(
                                chain,
                                &format!("/tx/{txid}/status"),
                            ),
                            fetch_raw(txid),
                        )
                        .await;
                        (txid, status, raw)
                    }))
                    .buffer_unordered(ANCESTRY_FETCH_CONCURRENCY)
                    .collect::<Vec<_>>();

                let outspend_fetches =
                    fetch_outspends_wave(chain, &ops_to_fetch, use_batch_outspends);

                let (tx_results, outspend_results) =
                    futures_util::future::join(tx_fetches, outspend_fetches).await;
                for (txid, status, raw) in tx_results {
                    wave_statuses.insert(txid, status);
                    if let Some(raw) = raw {
                        wave_raws.insert(txid, raw);
                    }
                }
                wave_outspends.extend(outspend_results);
            } else {
                // Boundary path: check status first so an excess unconfirmed ancestor never
                // fetches its raw transaction body.
                let status_results =
                    stream::iter(txids_to_fetch.iter().copied().map(|txid| async move {
                        let status = json_optional::<esplora_client::TxStatus>(
                            chain,
                            &format!("/tx/{txid}/status"),
                        )
                        .await;
                        (txid, status)
                    }))
                    .buffer_unordered(ANCESTRY_FETCH_CONCURRENCY)
                    .collect::<Vec<_>>()
                    .await;
                for (txid, status) in status_results {
                    wave_statuses.insert(txid, status);
                }

                let mut remaining_unconfirmed =
                    MAX_ANCESTORS.saturating_sub(evidence.unconfirmed.len());
                let mut raw_txids = Vec::new();
                for &txid in &txids_to_fetch {
                    if let Some(Ok(status)) = wave_statuses.get(&txid) {
                        let confirmed = status.as_ref().is_some_and(|s| s.confirmed);
                        if confirmed {
                            raw_txids.push(txid);
                        } else if remaining_unconfirmed > 0 {
                            remaining_unconfirmed -= 1;
                            raw_txids.push(txid);
                        }
                    }
                }

                let allowed_raw: BTreeSet<Txid> = raw_txids.iter().copied().collect();
                let eligible_ops: Vec<OutPoint> = ops_to_fetch
                    .iter()
                    .copied()
                    .filter(|op| {
                        evidence.transactions.contains_key(&op.txid)
                            || allowed_raw.contains(&op.txid)
                    })
                    .collect();

                let raw_fetches = stream::iter(raw_txids.into_iter().map(|txid| async move {
                    let raw = fetch_raw(txid).await;
                    (txid, raw)
                }))
                .buffer_unordered(ANCESTRY_FETCH_CONCURRENCY)
                .collect::<Vec<_>>();

                let outspend_fetches =
                    fetch_outspends_wave(chain, &eligible_ops, use_batch_outspends);

                let (raw_results, outspend_results) =
                    futures_util::future::join(raw_fetches, outspend_fetches).await;
                for (txid, raw) in raw_results {
                    if let Some(raw) = raw {
                        wave_raws.insert(txid, raw);
                    }
                }
                wave_outspends.extend(outspend_results);
            }

            // Concurrently prefetch unique uncached block hashes needed by confirmed txs in this wave.
            let mut heights_to_fetch: BTreeSet<u32> = BTreeSet::new();
            for status_res in wave_statuses.values() {
                if let Ok(Some(status)) = status_res {
                    if status.confirmed {
                        if let Some(h) = status.block_height {
                            if h <= chain_height
                                && h <= ord_height
                                && !block_hashes.contains_key(&h)
                            {
                                heights_to_fetch.insert(h);
                            }
                        }
                    }
                }
            }
            let mut wave_block_errors: HashMap<u32, Failure> = HashMap::new();
            if !heights_to_fetch.is_empty() {
                let hash_results = stream::iter(
                    heights_to_fetch
                        .into_iter()
                        .map(|h| async move { (h, block_hash(chain, h).await) }),
                )
                .buffer_unordered(ANCESTRY_FETCH_CONCURRENCY)
                .collect::<Vec<_>>()
                .await;
                for (h, res) in hash_results {
                    match res {
                        Ok(hash) => {
                            block_hashes.insert(h, hash);
                        }
                        Err(err) => {
                            wave_block_errors.insert(h, err);
                        }
                    }
                }
            }

            // Deterministic sequential verification in original order.
            let mut next_wave = Vec::new();
            for (op, path, expected_spender, origin) in wave {
                *failure_origin = Some(origin);
                let now = wasm_now_secs();
                if now < started || now - started > MAX_LIFETIME {
                    return Err(Failure("review_stale"));
                }
                if path.len() > MAX_ANCESTORS {
                    return Err(limit());
                }
                if path.contains(&op.txid) {
                    return Err(inconsistent());
                }
                if let Some(spender) = expected_spender {
                    if evidence
                        .spends
                        .insert(op, spender)
                        .is_some_and(|old| old != spender)
                    {
                        return Err(inconsistent());
                    }
                    if targets.contains_key(&op) {
                        return Err(inconsistent());
                    }
                }
                if !evidence.transactions.contains_key(&op.txid) {
                    if evidence.transactions.len() >= MAX_ANCESTORS + MAX_ROOTS {
                        return Err(limit());
                    }
                    let status = match wave_statuses.remove(&op.txid) {
                        Some(res) => res?,
                        None => {
                            json_optional::<esplora_client::TxStatus>(
                                chain,
                                &format!("/tx/{}/status", op.txid),
                            )
                            .await?
                        }
                    };
                    let confirmed = status.as_ref().is_some_and(|status| status.confirmed);
                    if !confirmed && evidence.unconfirmed.len() >= MAX_ANCESTORS {
                        return Err(limit());
                    }
                    let remaining = MAX_BYTES.checked_sub(total_bytes).ok_or_else(limit)?;
                    let fetched = match wave_raws.remove(&op.txid) {
                        Some(res) => res?,
                        None => chain
                            .get_bounded_bytes(
                                &format!("/tx/{}/raw", op.txid),
                                MAX_BODY.min(remaining),
                            )
                            .await
                            .map_err(|error| {
                                if matches!(error, esplora_client::Error::InvalidResponse) {
                                    limit()
                                } else {
                                    Failure("backend_unavailable")
                                }
                            })?,
                    };
                    let raw = if let Some(raw) = fetched {
                        total_bytes = total_bytes
                            .checked_add(raw.len())
                            .filter(|n| *n <= MAX_BYTES)
                            .ok_or_else(limit)?;
                        if status.is_none() {
                            return Err(Failure("status_unavailable"));
                        }
                        raw
                    } else {
                        if confirmed {
                            return Err(inconsistent());
                        }
                        evidence.unpublished.insert(op.txid);
                        supplied
                            .bodies
                            .get(&op.txid)
                            .cloned()
                            .ok_or_else(unavailable)?
                    };
                    let tx = authenticate(&raw, op.txid)?;
                    if confirmed {
                        let status = status.as_ref().ok_or(Failure("status_unavailable"))?;
                        let height = status.block_height.ok_or(Failure("status_unavailable"))?;
                        let block = status.block_hash.ok_or(Failure("status_unavailable"))?;
                        if height > chain_height {
                            return Err(inconsistent());
                        }
                        if height > ord_height {
                            return Err(Failure("indexer_stale"));
                        }
                        let expected_block = if let Some(&cached) = block_hashes.get(&height) {
                            cached
                        } else if let Some(&err) = wave_block_errors.get(&height) {
                            return Err(err);
                        } else {
                            let h = block_hash(chain, height).await?;
                            block_hashes.insert(height, h);
                            h
                        };
                        if expected_block != block {
                            return Err(Failure("chain_mismatch"));
                        }
                        evidence.confirmed.insert(op.txid);
                    } else {
                        if tx.is_coinbase() {
                            return Err(inconsistent());
                        }
                        pending_vsize = pending_vsize
                            .checked_add(tx.vsize())
                            .filter(|n| *n <= MAX_VBYTES)
                            .ok_or_else(limit)?;
                        evidence.unconfirmed.insert(op.txid);
                    }
                    evidence.transactions.insert(op.txid, tx);
                }
                let tx = &evidence.transactions[&op.txid];
                let output = tx
                    .output
                    .get(op.vout as usize)
                    .ok_or(Failure("prevout_mismatch"))?;
                if targets.get(&op).is_some_and(|expected| expected != output) {
                    return Err(Failure("prevout_mismatch"));
                }
                // Unpublished candidates may spend roots that are currently unspent.
                // They may never override an observed different spender. Missing
                // observations are allowed only for the candidate's own outputs.
                let observed = match wave_outspends.get(&op) {
                    Some(Ok(status)) => status.clone(),
                    Some(Err(err)) => return Err(*err),
                    None => {
                        json_optional::<esplora_client::OutputStatus>(
                            chain,
                            &format!("/tx/{}/outspend/{}", op.txid, op.vout),
                        )
                        .await?
                    }
                };
                match (expected_spender, observed) {
                    (Some((id, vin)), Some(status)) if status.spent => {
                        if status.txid != Some(id) || status.vin != Some(vin as u64) {
                            return Err(Failure("outpoint_spent"));
                        }
                    }
                    (Some((id, _)), Some(_)) if !evidence.unpublished.contains(&id) => {
                        return Err(Failure("outpoint_spent"));
                    }
                    (None, Some(status)) if status.spent => {
                        return Err(Failure("outpoint_spent"));
                    }
                    (_, None) if !evidence.unpublished.contains(&op.txid) => {
                        return Err(Failure("status_unavailable"));
                    }
                    _ => {}
                }
                if !seen.insert(op) {
                    continue;
                }
                if evidence.confirmed.contains(&op.txid) {
                    if evidence.roots.len() >= MAX_ROOTS {
                        return Err(limit());
                    }
                    evidence.roots.insert(op, output.clone());
                } else if expanded.insert(op.txid) {
                    let mut path = path;
                    path.push(op.txid);
                    for (index, input) in tx.input.iter().enumerate() {
                        next_wave.push((
                            input.previous_output,
                            path.clone(),
                            Some((op.txid, index)),
                            origin,
                        ));
                    }
                }
            }
            wave = next_wave;
        }
        *failure_origin = None;
        if supplied
            .required
            .iter()
            .any(|id| !evidence.transactions.contains_key(id) && !exempt_required.contains(id))
        {
            return Err(inconsistent());
        }
        for id in &evidence.unconfirmed {
            let tx = &evidence.transactions[id];
            let inputs = tx
                .input
                .iter()
                .map(|input| {
                    evidence
                        .prevout(input.previous_output)
                        .map(|o| o.value.to_sat())
                })
                .collect::<Result<Vec<_>>>()?;
            if checked_sum(tx.output.iter().map(|o| o.value.to_sat()))? > checked_sum(inputs)? {
                return Err(inconsistent());
            }
        }
        Ok(evidence)
    }
    pub async fn verify_named_reveal(
        &self,
        chain: &esplora_client::AsyncClient<SyncSleeper>,
        txid: Txid,
        chain_height: u32,
        ord_height: u32,
    ) -> Result<()> {
        if self.confirmed.contains(&txid) {
            return Ok(());
        }
        if self.unconfirmed.contains(&txid) {
            return Err(Failure("named_inscription_unconfirmed"));
        }
        let status: esplora_client::TxStatus = json(chain, &format!("/tx/{txid}/status")).await?;
        if !status.confirmed {
            return Err(Failure("named_inscription_unconfirmed"));
        }
        let height = status.block_height.ok_or(Failure("status_unavailable"))?;
        if height > chain_height || height > ord_height {
            return Err(Failure("indexer_stale"));
        }
        if Some(block_hash(chain, height).await?) != status.block_hash {
            return Err(Failure("chain_mismatch"));
        }
        Ok(())
    }
    fn prevout(&self, op: OutPoint) -> Result<&TxOut> {
        self.transactions
            .get(&op.txid)
            .and_then(|tx| tx.output.get(op.vout as usize))
            .ok_or(Failure("prevout_mismatch"))
    }
    /// Follow one already-indexed inscription. Witness bytes never participate.
    /// None means it left the reviewed input closure (including fees or `OP_RETURN`).
    pub fn trace(
        &self,
        mut op: OutPoint,
        mut offset: u64,
        targets: &BTreeMap<OutPoint, TxOut>,
    ) -> Result<Option<(OutPoint, u64)>> {
        for _ in 0..=MAX_ANCESTORS {
            if offset >= self.prevout(op)?.value.to_sat() {
                return Err(Failure("asset_identity_unverified"));
            }
            if targets.contains_key(&op) {
                return Ok(Some((op, offset)));
            }
            let Some((next, index)) = self.spends.get(&op) else {
                return Ok(None);
            };
            let tx = &self.transactions[next];
            let prefix = checked_sum(
                tx.input[..*index]
                    .iter()
                    .map(|input| {
                        self.prevout(input.previous_output)
                            .map(|o| o.value.to_sat())
                    })
                    .collect::<Result<Vec<_>>>()?,
            )?;
            let position = prefix.checked_add(offset).ok_or_else(inconsistent)?;
            let mut start = 0u64;
            let mut found = None;
            for (vout, output) in tx.output.iter().enumerate() {
                let end = start
                    .checked_add(output.value.to_sat())
                    .ok_or_else(inconsistent)?;
                if position < end {
                    if output.script_pubkey.is_op_return() {
                        return Ok(None);
                    }
                    found = Some((OutPoint::new(*next, vout as u32), position - start));
                    break;
                }
                start = end;
            }
            let Some(point) = found else {
                return Ok(None);
            };
            (op, offset) = point;
        }
        Err(limit())
    }

    /// One wallet-authenticated parent with only confirmed roots. Keep the
    /// trace internal so a host cannot submit its own ancestry or balances.
    pub(crate) fn trace_direct_transfer(
        tx: &Transaction,
        roots: &BTreeMap<OutPoint, TxOut>,
        holdings: &std::collections::HashMap<OutPoint, Vec<(String, u128)>>,
    ) -> Result<std::collections::HashMap<OutPoint, Vec<(String, u128)>>> {
        let id = tx.compute_txid();
        let evidence = Self {
            transactions: [(id, tx.clone())].into(),
            roots: roots.clone(),
            unconfirmed: [id].into(),
            confirmed: roots.keys().map(|op| op.txid).collect(),
            unpublished: BTreeSet::new(),
            spends: tx
                .input
                .iter()
                .enumerate()
                .map(|(i, input)| (input.previous_output, (id, i)))
                .collect(),
        };
        let targets = tx
            .output
            .iter()
            .enumerate()
            .map(|(i, out)| (OutPoint::new(id, i as u32), out.clone()))
            .collect();
        evidence.trace_runes(holdings, &targets)
    }

    /// Trace confirmed rune holdings across every unconfirmed ancestor in
    /// topological order, returning only the exact balances that reach `targets`.
    ///
    /// Unconditionally inspects every unconfirmed ancestor for Runestones even
    /// when `root_runes` is empty: cenotaphs, etchings, mints, rune burns,
    /// overflow, and edict/entry limit overruns fail closed. Pure rune transfers
    /// depend only on txid-committed inputs and outputs, never on input
    /// witnesses. Non-`OP_RETURN` unspent ancestor outputs (such as seller rune
    /// split change) remain outside `targets` and are omitted from the result.
    pub fn trace_runes(
        &self,
        root_runes: &std::collections::HashMap<OutPoint, Vec<(String, u128)>>,
        targets: &BTreeMap<OutPoint, TxOut>,
    ) -> Result<std::collections::HashMap<OutPoint, Vec<(String, u128)>>> {
        use ordinals::{Artifact, RuneId, Runestone};

        let mut outpoint_runes: BTreeMap<OutPoint, BTreeMap<RuneId, u128>> = BTreeMap::new();
        let mut distinct_ids: BTreeSet<RuneId> = BTreeSet::new();
        let mut total_entries: usize = 0;

        for (outpoint, holdings) in root_runes {
            if !self.roots.contains_key(outpoint) || holdings.is_empty() {
                return Err(Failure("asset_identity_unverified"));
            }
            let mut map = BTreeMap::new();
            for (id_str, amount) in holdings {
                let rune_id = id_str
                    .parse::<RuneId>()
                    .map_err(|_| Failure("asset_identity_unverified"))?;
                if rune_id == RuneId::default() || rune_id.to_string() != *id_str || *amount == 0 {
                    return Err(Failure("asset_identity_unverified"));
                }
                if map.insert(rune_id, *amount).is_some() {
                    return Err(inconsistent());
                }
                distinct_ids.insert(rune_id);
                if distinct_ids.len() > MAX_ANCESTOR_RUNE_IDS {
                    return Err(limit());
                }
                total_entries = total_entries
                    .checked_add(1)
                    .filter(|n| *n <= MAX_ANCESTOR_RUNE_ENTRIES)
                    .ok_or_else(limit)?;
            }
            outpoint_runes.insert(*outpoint, map);
        }

        // Build deterministic topological order over `self.unconfirmed`.
        let mut in_degree: BTreeMap<Txid, usize> = BTreeMap::new();
        let mut children: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();
        for &txid in &self.unconfirmed {
            let tx = self.transactions.get(&txid).ok_or_else(inconsistent)?;
            let mut parent_txids = BTreeSet::new();
            for input in &tx.input {
                if self.unconfirmed.contains(&input.previous_output.txid) {
                    if parent_txids.insert(input.previous_output.txid) {
                        children
                            .entry(input.previous_output.txid)
                            .or_default()
                            .push(txid);
                    }
                } else if !self.roots.contains_key(&input.previous_output) {
                    return Err(inconsistent());
                }
            }
            in_degree.insert(txid, parent_txids.len());
        }

        let mut ready: BTreeSet<Txid> = in_degree
            .iter()
            .filter_map(|(&txid, &deg)| (deg == 0).then_some(txid))
            .collect();
        let mut processed = 0usize;

        while let Some(txid) = ready.pop_first() {
            processed += 1;
            let tx = self.transactions.get(&txid).ok_or_else(inconsistent)?;

            // Unconditionally inspect every unconfirmed ancestor's Runestone,
            // even if inputs carry zero runes (blocks unconfirmed mints,
            // etchings, cenotaphs, and oversized edict lists).
            let runestone = match Runestone::decipher(tx) {
                None => None,
                Some(Artifact::Cenotaph(_)) => {
                    return Err(Failure("unsupported_request"));
                }
                Some(Artifact::Runestone(rs)) => {
                    if rs.etching.is_some() || rs.mint.is_some() {
                        return Err(Failure("unsupported_request"));
                    }
                    if rs.edicts.len() > MAX_ANCESTOR_RUNE_EDICTS {
                        return Err(limit());
                    }
                    Some(rs)
                }
            };

            let mut unallocated: BTreeMap<RuneId, u128> = BTreeMap::new();
            for input in &tx.input {
                if let Some(held) = outpoint_runes.get(&input.previous_output) {
                    for (&id, &amount) in held {
                        let entry = unallocated.entry(id).or_insert(0);
                        *entry = entry.checked_add(amount).ok_or_else(inconsistent)?;
                    }
                }
            }

            if !unallocated.is_empty() {
                let input_totals = unallocated.clone();
                let non_op_return: Vec<usize> = tx
                    .output
                    .iter()
                    .enumerate()
                    .filter(|(_, out)| !out.script_pubkey.is_op_return())
                    .map(|(vout, _)| vout)
                    .collect();

                let mut outputs: BTreeMap<usize, BTreeMap<RuneId, u128>> = BTreeMap::new();
                let mut allocate = |vout: usize, id: RuneId, amount: u128| -> Result<()> {
                    if amount == 0 {
                        return Ok(());
                    }
                    let out = tx.output.get(vout).ok_or_else(inconsistent)?;
                    if out.script_pubkey.is_op_return() {
                        return Err(Failure("unsupported_request"));
                    }
                    let per_vout = outputs.entry(vout).or_default();
                    if let Some(existing) = per_vout.get_mut(&id) {
                        *existing = existing.checked_add(amount).ok_or_else(inconsistent)?;
                    } else {
                        total_entries = total_entries
                            .checked_add(1)
                            .filter(|n| *n <= MAX_ANCESTOR_RUNE_ENTRIES)
                            .ok_or_else(limit)?;
                        per_vout.insert(id, amount);
                    }
                    Ok(())
                };

                match runestone {
                    None => {
                        let first = *non_op_return
                            .first()
                            .ok_or(Failure("unsupported_request"))?;
                        for (id, amount) in std::mem::take(&mut unallocated) {
                            allocate(first, id, amount)?;
                        }
                    }
                    Some(rs) => {
                        let placeholder = RuneId::default();
                        for edict in &rs.edicts {
                            if edict.id == placeholder {
                                continue;
                            }
                            let Some(balance) = unallocated.get_mut(&edict.id) else {
                                continue;
                            };
                            if *balance == 0 {
                                continue;
                            }
                            let output =
                                usize::try_from(edict.output).map_err(|_| inconsistent())?;
                            match output.cmp(&tx.output.len()) {
                                std::cmp::Ordering::Equal => {
                                    if edict.amount == 0 {
                                        let count = non_op_return.len() as u128;
                                        if let Some(share) = balance.checked_div(count) {
                                            let rem =
                                                balance.checked_rem(count).unwrap_or(0) as usize;
                                            for (pos, &vout) in non_op_return.iter().enumerate() {
                                                let allocation = share + u128::from(pos < rem);
                                                allocate(vout, edict.id, allocation)?;
                                            }
                                            *balance = 0;
                                        }
                                    } else {
                                        for &vout in &non_op_return {
                                            if *balance == 0 {
                                                break;
                                            }
                                            let allocation = edict.amount.min(*balance);
                                            allocate(vout, edict.id, allocation)?;
                                            *balance -= allocation;
                                        }
                                    }
                                }
                                std::cmp::Ordering::Less => {
                                    let allocation = if edict.amount == 0 {
                                        *balance
                                    } else {
                                        edict.amount.min(*balance)
                                    };
                                    allocate(output, edict.id, allocation)?;
                                    *balance -= allocation;
                                }
                                std::cmp::Ordering::Greater => {
                                    return Err(inconsistent());
                                }
                            }
                        }

                        let remainder_target = match rs.pointer {
                            Some(pointer) => usize::try_from(pointer).ok(),
                            None => non_op_return.first().copied(),
                        };
                        for (id, amount) in std::mem::take(&mut unallocated) {
                            if amount == 0 {
                                continue;
                            }
                            match remainder_target {
                                Some(vout) if vout < tx.output.len() => {
                                    allocate(vout, id, amount)?;
                                }
                                _ => return Err(Failure("unsupported_request")),
                            }
                        }
                    }
                }

                // Exact conservation check: sum(outputs) == sum(inputs) for every rune id.
                let mut output_totals: BTreeMap<RuneId, u128> = BTreeMap::new();
                for per_vout in outputs.values() {
                    for (&id, &amount) in per_vout {
                        let entry = output_totals.entry(id).or_insert(0);
                        *entry = entry.checked_add(amount).ok_or_else(inconsistent)?;
                    }
                }
                if output_totals != input_totals {
                    return Err(inconsistent());
                }

                for (vout, balances) in outputs {
                    if !balances.is_empty() {
                        let vout_u32 = u32::try_from(vout).map_err(|_| inconsistent())?;
                        outpoint_runes.insert(OutPoint::new(txid, vout_u32), balances);
                    }
                }
            }

            if let Some(next_children) = children.get(&txid) {
                for &child in next_children {
                    let deg = in_degree.get_mut(&child).ok_or_else(inconsistent)?;
                    *deg = deg.checked_sub(1).ok_or_else(inconsistent)?;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }

        if processed != self.unconfirmed.len() {
            return Err(inconsistent());
        }

        let mut result: std::collections::HashMap<OutPoint, Vec<(String, u128)>> =
            std::collections::HashMap::new();
        for target_op in targets.keys() {
            if let Some(balances) = outpoint_runes.get(target_op) {
                let held: Vec<(String, u128)> = balances
                    .iter()
                    .filter(|(_, &amount)| amount > 0)
                    .map(|(id, &amount)| (id.to_string(), amount))
                    .collect();
                if !held.is_empty() {
                    result.insert(*target_op, held);
                }
            }
        }

        Ok(result)
    }
}

#[cfg(all(test, feature = "network"))]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{absolute, transaction, Amount, ScriptBuf, Sequence, TxIn, Witness};
    fn transaction(inputs: Vec<OutPoint>, values: &[u64]) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: values
                .iter()
                .map(|n| TxOut {
                    value: Amount::from_sat(*n),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        }
    }
    fn fixture() -> (AncestryEvidence, BTreeMap<OutPoint, TxOut>, OutPoint) {
        let root = transaction(vec![OutPoint::null()], &[10_000, 50_000]);
        let root_id = root.compute_txid();
        let first = transaction(
            vec![OutPoint::new(root_id, 0), OutPoint::new(root_id, 1)],
            &[2_000, 8_000, 49_000],
        );
        let first_id = first.compute_txid();
        let second = transaction(
            vec![OutPoint::new(first_id, 2), OutPoint::new(first_id, 1)],
            &[50_000, 6_000],
        );
        let second_id = second.compute_txid();
        let target = OutPoint::new(second_id, 1);
        let targets = [(target, second.output[1].clone())].into_iter().collect();
        let spends = [
            (OutPoint::new(root_id, 0), (first_id, 0)),
            (OutPoint::new(root_id, 1), (first_id, 1)),
            (OutPoint::new(first_id, 2), (second_id, 0)),
            (OutPoint::new(first_id, 1), (second_id, 1)),
        ]
        .into_iter()
        .collect();
        let roots = [
            (OutPoint::new(root_id, 0), root.output[0].clone()),
            (OutPoint::new(root_id, 1), root.output[1].clone()),
        ]
        .into_iter()
        .collect();
        (
            AncestryEvidence {
                transactions: [root, first, second]
                    .into_iter()
                    .map(|tx| (tx.compute_txid(), tx))
                    .collect(),
                roots,
                unconfirmed: [first_id, second_id].into_iter().collect(),
                confirmed: [root_id].into_iter().collect(),
                unpublished: BTreeSet::new(),
                spends,
            },
            targets,
            OutPoint::new(root_id, 0),
        )
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn tracing_binds_offsets_and_ignores_witness_alternatives() {
        let (mut graph, targets, root) = fixture();
        let expected = Some((*targets.keys().next().unwrap(), 0));
        assert_eq!(graph.trace(root, 3_000, &targets).unwrap(), expected);
        for witness in [
            vec![b"ordinary witness".to_vec()],
            vec![vec![0, 99, 3, b'o', b'r', b'd', 104]],
            vec![vec![0; 1024], vec![1; 65]],
        ] {
            for txid in graph.unconfirmed.clone() {
                let tx = graph.transactions.get_mut(&txid).unwrap();
                tx.input[0].witness = Witness::from_slice(&witness);
                assert_eq!(tx.compute_txid(), txid);
            }
            assert_eq!(graph.trace(root, 3_000, &targets).unwrap(), expected);
        }
        // Distinct offsets remain distinct. Co-located asset IDs are tested at the review seam.
        assert_eq!(graph.trace(root, 3_001, &targets).unwrap().unwrap().1, 1);
        assert_eq!(
            graph.trace(root, 10_000, &targets),
            Err(Failure("asset_identity_unverified"))
        );
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn tracing_does_not_invent_delivery_from_fees_burns_or_unspent_branches() {
        let (mut graph, targets, root) = fixture();
        // This sat exits through a branch the purchase does not spend.
        assert_eq!(graph.trace(root, 0, &targets).unwrap(), None);
        let target = *targets.keys().next().unwrap();
        graph.transactions.get_mut(&target.txid).unwrap().output[1].script_pubkey =
            ScriptBuf::from_bytes(vec![0x6a]);
        assert_eq!(graph.trace(root, 3_000, &targets).unwrap(), None);
        graph.transactions.get_mut(&target.txid).unwrap().output[1].script_pubkey =
            ScriptBuf::new();
        graph.transactions.get_mut(&target.txid).unwrap().output[1].value = Amount::from_sat(0);
        assert_eq!(graph.trace(root, 3_000, &targets).unwrap(), None);
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn decoder_bounds_counts_and_bytes_before_allocating_or_trusting_identity() {
        let tx = transaction(vec![OutPoint::null()], &[1]);
        let bytes = bitcoin::consensus::serialize(&tx);
        assert_eq!(authenticate(&bytes, tx.compute_txid()).unwrap(), tx);
        assert_eq!(
            authenticate(&bytes, Txid::from_byte_array([7; 32])).unwrap_err(),
            Failure("parent_identity_mismatch")
        );
        let mut suffix = bytes.clone();
        suffix.push(0);
        assert!(precheck_body(&suffix).is_err());
        for length in 0..bytes.len() {
            assert!(precheck_body(&bytes[..length]).is_err());
        }
        let mut count = vec![2, 0, 0, 0];
        count.extend(bitcoin::consensus::serialize(&bitcoin::VarInt(
            MAX_IO as u64 + 1,
        )));
        assert_eq!(precheck_body(&count), Err(limit()));
        let exact = transaction(vec![OutPoint::null(); MAX_IO], &vec![1; MAX_IO]);
        assert!(precheck_body(&bitcoin::consensus::serialize(&exact)).is_ok());
        assert_eq!(precheck_body(&vec![0; MAX_BODY + 1]), Err(limit()));
        assert_eq!(
            checked_sum([bitcoin::Amount::MAX_MONEY.to_sat(), 1]),
            Err(inconsistent())
        );
        assert_eq!(checked_sum([u64::MAX, 1]), Err(inconsistent()));
    }
}

#[cfg(all(test, feature = "network"))]
mod supplied_contract_tests {
    use super::*;
    use crate::psbt_batch::{ParentEvidenceV1, ParentTransactionV1, MAX_SUPPLIED_PARENT_BYTES};
    use bitcoin::{Amount, Psbt, ScriptBuf, TxIn, Witness};
    fn tx(op: OutPoint) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: op,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }
    fn evidence(parent: &Transaction) -> ParentEvidenceV1 {
        ParentEvidenceV1 {
            version: 1,
            transactions: vec![ParentTransactionV1 {
                txid: parent.compute_txid().to_string(),
                raw_tx_hex: hex::encode(bitcoin::consensus::serialize(parent)),
            }],
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn transport_bounds_and_duplicate_identity_are_strict() {
        let parent = tx(OutPoint::null());
        let good = evidence(&parent);
        assert!(good.validate().is_ok());
        let mut duplicate = good.clone();
        duplicate
            .transactions
            .push(duplicate.transactions[0].clone());
        assert!(duplicate.validate().is_err());
        for version in [0, 2, 255] {
            let mut bad = good.clone();
            bad.version = version;
            assert!(bad.validate().is_err());
        }
        for raw in [
            "00".repeat(MAX_SUPPLIED_PARENT_BYTES + 1),
            "A0".repeat(10),
            "0".repeat(21),
            "gg".repeat(10),
        ] {
            let mut bad = good.clone();
            bad.transactions[0].raw_tx_hex = raw;
            assert!(bad.validate().is_err());
        }
        let mut exact = good.clone();
        exact.transactions[0].raw_tx_hex = "00".repeat(MAX_SUPPLIED_PARENT_BYTES);
        assert_eq!(exact.validate().unwrap(), MAX_SUPPLIED_PARENT_BYTES);
        for json in [
            r#"{"version":1,"transactions":[],"trust":true}"#,
            r#"{"version":1,"version":1,"transactions":[]}"#,
            r#"{"version":1,"transactions":null}"#,
        ] {
            assert!(serde_json::from_str::<ParentEvidenceV1>(json).is_err());
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn supplied_bytes_are_hash_bound_and_conflicting_sources_refuse() {
        let parent = tx(OutPoint::null());
        let mut psbt = Psbt::from_unsigned_tx(tx(OutPoint::new(parent.compute_txid(), 0))).unwrap();
        let mut wrong = evidence(&parent);
        wrong.transactions[0].txid = "ab".repeat(32);
        assert!(matches!(
            SuppliedParents::collect(&psbt, Some(&wrong)),
            Err(Failure("parent_identity_mismatch"))
        ));
        psbt.inputs[0].non_witness_utxo = Some(parent.clone());
        assert!(SuppliedParents::collect(&psbt, Some(&evidence(&parent))).is_ok());
        let mut alternate = parent.clone();
        alternate.input[0].witness = Witness::from_slice(&[vec![1; 64]]);
        assert_eq!(alternate.compute_txid(), parent.compute_txid());
        assert!(matches!(
            SuppliedParents::collect(&psbt, Some(&evidence(&alternate))),
            Err(Failure("evidence_inconsistent"))
        ));
        psbt.inputs[0].non_witness_utxo = Some(alternate);
        assert!(SuppliedParents::collect(&psbt, Some(&evidence(&parent))).is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn embedded_parent_vectors_are_checked_before_psbt_decode() {
        let parent = tx(OutPoint::null());
        let mut psbt = Psbt::from_unsigned_tx(tx(OutPoint::new(parent.compute_txid(), 0))).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(parent.clone());
        psbt.outputs[0].redeem_script = Some(ScriptBuf::from_bytes(vec![81]));
        assert!(precheck_psbt(&psbt.serialize()).is_ok());
        psbt.inputs[0].non_witness_utxo = None;
        // Append a malformed parent key before the first input map terminator.
        let valid = Psbt::from_unsigned_tx(tx(OutPoint::new(parent.compute_txid(), 0))).unwrap();
        let mut raw = valid.serialize();
        let mut body = vec![2, 0, 0, 0];
        body.extend(bitcoin::consensus::serialize(&bitcoin::VarInt(2501)));
        let mut field = vec![1, 0];
        field.extend(bitcoin::consensus::serialize(&bitcoin::VarInt(
            body.len() as u64
        )));
        field.extend(body);
        raw.splice(raw.len() - 2..raw.len() - 2, field);
        assert_eq!(precheck_psbt(&raw), Err(limit()));
        let mut valid = valid.serialize();
        valid.push(0);
        assert!(
            precheck_psbt(&valid).is_ok(),
            "existing trailing-byte finding remains available"
        );
    }
}

#[cfg(all(test, feature = "network"))]
mod confirmation_tests {
    use super::*;
    #[test]
    fn unpublished_parents_are_unconfirmed_but_unobserved_status_stays_unknown() {
        use crate::review_facts::InputConfirmationStatus::*;
        use bitcoin::hashes::Hash;
        let confirmed = Txid::from_byte_array([1; 32]);
        let pending = Txid::from_byte_array([2; 32]);
        let unpublished = Txid::from_byte_array([3; 32]);
        let absent = Txid::from_byte_array([4; 32]);
        let evidence = AncestryEvidence {
            transactions: BTreeMap::new(),
            roots: BTreeMap::new(),
            confirmed: [confirmed].into(),
            unconfirmed: [pending, unpublished].into(),
            unpublished: [unpublished].into(),
            spends: BTreeMap::new(),
        };
        assert_eq!(evidence.confirmation(&confirmed), Confirmed);
        assert_eq!(evidence.confirmation(&pending), Unconfirmed);
        assert_eq!(evidence.confirmation(&unpublished), Unconfirmed);
        assert_eq!(evidence.confirmation(&absent), Unknown);
    }
}
