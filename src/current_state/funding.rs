//! Build the final BDK update incrementally. Never retain a second copy of
//! all decoded Esplora transactions or an all-output status map.
use super::{reuse::Bodies, CurrentStateError, SyncSleeper};
use bdk_chain::{BlockId, ConfirmationBlockTime, TxUpdate};
use bitcoin::{Amount, OutPoint, Transaction, TxOut, Txid};
use esplora_client::{AsyncClient, OutputStatus, TxStatus};
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

type Client = AsyncClient<SyncSleeper>;
// Upstream mempool-electrs accepts up to 50 txids per `/txs/outspends` query;
// `BATCH_OUTPUTS` independently caps total outputs per batch under the 1 MiB
// client wire limit.
pub(super) const BATCH_IDS: usize = esplora_client::MAX_OUTSPENDS_BATCH_IDS;
// A spent entry includes a transaction ID and confirmation data. Allow 512
// bytes per output under the client's independent 1 MiB decoded wire limit.
// Decide before dispatch. Never retry a failed or malformed batch as singles.
pub(super) const BATCH_OUTPUTS: usize = 2048;

pub(super) struct Body {
    pub tx: Arc<Transaction>,
    pub prevouts: Vec<(OutPoint, TxOut)>,
}

async fn fetch_body(client: &Client, id: Txid) -> Result<Body, CurrentStateError> {
    let remote = client.funding_body(&id).await?;
    if remote.txid != id {
        return Err(CurrentStateError::Invalid(
            "funding transaction identity mismatch",
        ));
    }
    let tx = Arc::new(remote.to_tx());
    let prevouts = remote
        .vin
        .into_iter()
        .filter_map(|vin| {
            let prev = vin.prevout?;
            Some((
                OutPoint::new(vin.txid, vin.vout),
                TxOut {
                    value: Amount::from_sat(prev.value),
                    script_pubkey: prev.scriptpubkey,
                },
            ))
        })
        .collect();
    Ok(Body { tx, prevouts })
}

fn owned(
    outputs: &BTreeMap<OutPoint, TxOut>,
    id: Txid,
) -> impl Iterator<Item = (&OutPoint, &TxOut)> {
    outputs.range(OutPoint::new(id, 0)..=OutPoint::new(id, u32::MAX))
}

pub(super) async fn read(
    mut bodies: Bodies,
    batch_outspends: bool,
    client: &Client,
    outputs: &BTreeMap<OutPoint, TxOut>,
    statuses: &HashMap<Txid, TxStatus>,
    parallel: usize,
    start_time: u64,
) -> Result<TxUpdate<ConfirmationBlockTime>, CurrentStateError> {
    let body_client = if batch_outspends {
        client.for_funding_bodies()
    } else {
        client.clone()
    };
    // BTreeMap iteration keeps every transaction's wallet outputs together.
    let mut ids: Vec<_> = outputs.keys().map(|op| op.txid).collect();
    ids.dedup();
    let mut update = TxUpdate::default();
    let mut widths = BTreeMap::new();
    // Only the bounded in-flight reads own wire representations. The BDK
    // graph must receive complete transactions even for high-fanout payments.
    let reads = stream::iter(ids.iter().copied())
        .map(|id| {
            let candidate = bodies.remove(&id);
            let client = &body_client;
            async move {
                let status = statuses.get(&id);
                let body = match candidate.and_then(|known| known.for_status(status?)) {
                    Some(body) => body,
                    None => fetch_body(client, id).await?,
                };
                if body.tx.compute_txid() != id {
                    return Err(CurrentStateError::Invalid(
                        "funding transaction identity mismatch",
                    ));
                }
                for (op, expected) in owned(outputs, id) {
                    if body.tx.output.get(op.vout as usize) != Some(expected) {
                        return Err(CurrentStateError::Invalid("funding output mismatch"));
                    }
                }
                let fresh = status.ok_or(CurrentStateError::Invalid("missing funding status"))?;
                Ok::<_, CurrentStateError>((id, body, fresh))
            }
        })
        .buffer_unordered(parallel);
    futures_util::pin_mut!(reads);
    while let Some((id, body, status)) = reads.try_next().await? {
        match (
            status.confirmed,
            status.block_height,
            status.block_hash,
            status.block_time,
        ) {
            (true, Some(height), Some(hash), Some(confirmation_time)) => {
                update.anchors.insert((
                    ConfirmationBlockTime {
                        block_id: BlockId { height, hash },
                        confirmation_time,
                    },
                    id,
                ));
            }
            (false, None, None, None) => {
                update.seen_ats.insert((id, start_time));
            }
            _ => return Err(CurrentStateError::Invalid("incomplete funding status")),
        }
        widths.insert(id, body.tx.output.len());
        update.txouts.extend(body.prevouts);
        update.txs.push(body.tx);
    }
    let jobs = plan(&widths, outputs, batch_outspends);
    let concurrency = if batch_outspends {
        parallel.min(4)
    } else {
        parallel
    };
    stream::iter(jobs)
        .map(|job| check_spends(client, job, outputs, &widths))
        .buffer_unordered(concurrency)
        .try_for_each(|()| async { Ok(()) })
        .await?;
    Ok(update)
}

#[derive(Debug, PartialEq, Eq)]
enum SpendRead {
    Batch(Vec<Txid>),
    Single(OutPoint),
}

fn plan(
    widths: &BTreeMap<Txid, usize>,
    outputs: &BTreeMap<OutPoint, TxOut>,
    batch: bool,
) -> Vec<SpendRead> {
    let mut jobs = Vec::new();
    let mut ids = Vec::new();
    let mut count = 0;
    for (&id, &width) in widths {
        if !batch || width > BATCH_OUTPUTS {
            jobs.extend(owned(outputs, id).map(|(op, _)| SpendRead::Single(*op)));
            continue;
        }
        if ids.len() == BATCH_IDS || count + width > BATCH_OUTPUTS {
            jobs.push(SpendRead::Batch(std::mem::take(&mut ids)));
            count = 0;
        }
        ids.push(id);
        count += width;
    }
    if !ids.is_empty() {
        jobs.push(SpendRead::Batch(ids));
    }
    jobs
}

async fn check_spends(
    client: &Client,
    job: SpendRead,
    outputs: &BTreeMap<OutPoint, TxOut>,
    widths: &BTreeMap<Txid, usize>,
) -> Result<(), CurrentStateError> {
    match job {
        SpendRead::Single(op) => {
            let status = client.fresh_output_status(&op.txid, op.vout).await?;
            check_status(&status, true)?;
        }
        SpendRead::Batch(ids) => {
            let rows = client.get_outspends_batch(&ids).await?;
            if rows.len() != ids.len() {
                return Err(CurrentStateError::Invalid("incomplete outspend coverage"));
            }
            for (id, row) in ids.into_iter().zip(rows) {
                if row.len() != widths[&id] {
                    return Err(CurrentStateError::Invalid("incomplete outspend coverage"));
                }
                for (index, status) in row.into_iter().enumerate() {
                    check_status(
                        &status,
                        outputs.contains_key(&OutPoint::new(id, index as u32)),
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn check_status(status: &OutputStatus, claimed_unspent: bool) -> Result<(), CurrentStateError> {
    if status.spent != status.txid.is_some()
        || status.spent != status.vin.is_some()
        || status.spent != status.status.is_some()
    {
        return Err(CurrentStateError::Invalid("inconsistent outspend status"));
    }
    if claimed_unspent && status.spent {
        return Err(CurrentStateError::Invalid("output spent during read"));
    }
    Ok(())
}
