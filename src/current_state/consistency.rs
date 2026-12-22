//! Reject a transient indexer view before it can replace the wallet snapshot.
//! Statistics may veto a read, never supply a balance or a spendable output.
use super::{CurrentStateError, CurrentStateSnapshot, ScriptRead, SyncSleeper};
use bdk_chain::{BlockId, CheckPoint};
use bitcoin::{OutPoint, ScriptBuf};
use esplora_client::{AsyncClient, ScriptHashStats, Sleeper};
use futures_util::{stream, StreamExt, TryStreamExt};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Previous {
    by_script: BTreeMap<ScriptBuf, Vec<OutPoint>>,
    confirmed: BTreeMap<ScriptBuf, BlockId>,
}

impl Previous {
    // Independent of the bounded transaction-body cache. A full scan, a
    // missing prevout or a cache miss must not turn off loss detection.
    pub(super) fn capture(role: &bdk_wallet::Wallet, state: &CurrentStateSnapshot) -> Self {
        let mut previous = Self::default();
        for (op, output) in &state.outputs {
            let script = &output.script_pubkey;
            previous
                .by_script
                .entry(script.clone())
                .or_default()
                .push(*op);
            let Some(node) = role.tx_graph().get_tx_node(op.txid) else {
                continue;
            };
            if let Some(anchor) = node.anchors.iter().find(|a| {
                role.local_chain()
                    .get(a.block_id.height)
                    .is_some_and(|cp| cp.block_id() == a.block_id)
            }) {
                // If the oldest funding block remains on the chain, a
                // complete loss of confirmed history cannot be a reorg.
                previous
                    .confirmed
                    .entry(script.clone())
                    .and_modify(|block| {
                        if anchor.block_id.height < block.height {
                            *block = anchor.block_id;
                        }
                    })
                    .or_insert(anchor.block_id);
            }
        }
        previous
    }

    fn missing(&self, read: &ScriptRead) -> bool {
        let Some(old) = self.by_script.get(&read.script) else {
            return false;
        };
        let now: BTreeSet<_> = read
            .outputs
            .iter()
            .map(|u| OutPoint::new(u.txid, u.vout))
            .collect();
        old.iter().any(|op| !now.contains(op))
    }

    pub(super) async fn verify(
        &self,
        client: &AsyncClient<SyncSleeper>,
        reads: &[ScriptRead],
        changed_tip: bool,
        parallel: usize,
    ) -> Result<LostHistory, CurrentStateError> {
        let checks: Vec<_> = reads
            .iter()
            .filter(|r| changed_tip || self.missing(r))
            .map(|read| async move {
                let stats = client.get_scripthash_stats_fresh(&read.script).await?;
                validate(read, stats)?;
                let lost = self
                    .confirmed
                    .get(&read.script)
                    .copied()
                    .filter(|_| stats.chain_stats.funded_txo_count == 0);
                if lost.is_some() && !changed_tip {
                    return Err(CurrentStateError::Invalid(
                        "script activity changed during read",
                    ));
                }
                Ok(lost)
            })
            .collect();
        if checks.is_empty() {
            return Ok(LostHistory(Vec::new()));
        }
        // The tip endpoint can advance before the script index. Separate the
        // observations once per role, not once per script. Elapsed time alone
        // never establishes consistency.
        SyncSleeper::sleep(std::time::Duration::from_millis(200)).await;
        let lost = stream::iter(checks)
            .buffer_unordered(parallel)
            .try_collect::<Vec<_>>()
            .await?;
        Ok(LostHistory(lost.into_iter().flatten().collect()))
    }
}

pub(super) struct LostHistory(Vec<BlockId>);

impl LostHistory {
    // BDK preserves earlier checkpoints through the point of agreement and
    // replaces conflicting ones. A new tip alone is not evidence of a reorg.
    pub(super) fn check(self, chain: Option<&CheckPoint>) -> Result<(), CurrentStateError> {
        for block in self.0 {
            let displaced = chain.is_some_and(|tip| {
                tip.height() < block.height
                    || tip
                        .get(block.height)
                        .is_some_and(|cp| cp.hash() != block.hash)
            });
            if !displaced {
                return Err(CurrentStateError::Invalid(
                    "confirmed script history disappeared",
                ));
            }
        }
        Ok(())
    }
}

fn validate(read: &ScriptRead, stats: ScriptHashStats) -> Result<(), CurrentStateError> {
    let chain = stats.chain_stats;
    let pool = stats.mempool_stats;
    let active = super::has_activity(stats)?;
    // A briefly empty gap address can truncate discovery even if the missed
    // output has already been spent. Conversely a mempool-only tx may vanish.
    if !read.active && active {
        return Err(CurrentStateError::Invalid(
            "script activity changed during read",
        ));
    }
    // A mempool spend may consume a confirmed or a pending output. Compare
    // combined totals and bounds, without assuming which inputs were spent.
    let mut output_value = 0u128;
    let mut confirmed = 0u64;
    let mut confirmed_sats = 0u128;
    for row in &read.outputs {
        output_value += u128::from(row.value.to_sat());
        if row.status.confirmed {
            confirmed += 1;
            confirmed_sats += u128::from(row.value.to_sat());
        }
    }
    let count = read.outputs.len() as u64;
    if chain.spent_txo_count > chain.funded_txo_count
        || chain.spent_txo_sum > chain.funded_txo_sum
        || u64::from(chain.funded_txo_count) + u64::from(pool.funded_txo_count)
            != count + u64::from(chain.spent_txo_count) + u64::from(pool.spent_txo_count)
        || u128::from(chain.funded_txo_sum) + u128::from(pool.funded_txo_sum)
            != output_value + u128::from(chain.spent_txo_sum) + u128::from(pool.spent_txo_sum)
        || confirmed > u64::from(chain.funded_txo_count - chain.spent_txo_count)
        || count - confirmed > u64::from(pool.funded_txo_count)
        || confirmed_sats > u128::from(chain.funded_txo_sum - chain.spent_txo_sum)
        || output_value - confirmed_sats > u128::from(pool.funded_txo_sum)
    {
        return Err(CurrentStateError::Invalid(
            "script statistics disagree with outputs",
        ));
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use bitcoin::{hashes::Hash, Amount, Txid};
    use esplora_client::{ScriptHashTxsSummary, Utxo, UtxoStatus};

    #[test]
    fn split_totals_allow_chained_spends_but_reject_wrong_value_or_confirmation() {
        let summary = |funded_txo_count, funded_txo_sum, spent_txo_count, spent_txo_sum| {
            ScriptHashTxsSummary {
                funded_txo_count,
                funded_txo_sum,
                spent_txo_count,
                spent_txo_sum,
                tx_count: 2,
            }
        };
        // Of two confirmed outputs, one is spent in the mempool. A pending
        // change output is itself spent, leaving another pending output.
        let stats = ScriptHashStats {
            chain_stats: summary(2, 90_000, 0, 0),
            mempool_stats: summary(2, 70_000, 2, 80_000),
        };
        let row = |vout, value, confirmed: bool| Utxo {
            txid: Txid::from_byte_array([u8::try_from(vout).unwrap(); 32]),
            vout,
            value: Amount::from_sat(value),
            status: UtxoStatus {
                confirmed,
                block_height: confirmed.then_some(1),
                block_time: confirmed.then_some(1000),
                block_hash: confirmed.then_some(bitcoin::BlockHash::from_byte_array([7; 32])),
            },
        };
        let mut read = ScriptRead {
            script: ScriptBuf::new(),
            active: true,
            chain_tx_count: None,
            outputs: vec![row(0, 50_000, true), row(1, 30_000, false)],
        };
        assert!(validate(&read, stats).is_ok());
        read.outputs[1].value = Amount::from_sat(30_001);
        assert!(validate(&read, stats).is_err());
        read.outputs = vec![row(0, 50_000, false), row(1, 30_000, false)];
        assert!(validate(&read, stats).is_err());
        let corrupt = ScriptHashStats {
            chain_stats: summary(0, 0, 1, u64::MAX),
            mempool_stats: summary(u32::MAX, u64::MAX, 0, 0),
        };
        assert!(validate(&read, corrupt).is_err());
    }
}
