//! Only sealed holdings reads may populate this cache. An exported changeset,
//! host-supplied display data or a signing/review read is not proof of an
//! inscription's metadata or location.
use super::{Inscription, OrdError};
use crate::backend_error::BackendOperationV1;
use bdk_chain::{BlockId, CheckPoint};
use bitcoin::Network;
use std::collections::HashMap;

pub(super) type CachedInscriptions = HashMap<String, Inscription>;

pub(super) fn invalid() -> OrdError {
    OrdError::invalid_response(BackendOperationV1::InscriptionDetails)
}

/// Verified inscription metadata cache bounded by the current holdings and
/// anchored to the last verified chain checkpoint. A missing or replaced
/// checkpoint, provider switch, or outpoint/value change forces a live read.
pub(crate) struct InscriptionCache {
    provider: String,
    network: Network,
    anchor: BlockId,
    entries: CachedInscriptions,
}

impl InscriptionCache {
    pub(super) fn new(
        provider: &str,
        network: Network,
        anchor: BlockId,
        inscriptions: &[Inscription],
        output_heights: &HashMap<String, (Option<u32>, u64, bitcoin::ScriptBuf)>,
    ) -> Result<Self, OrdError> {
        let mut entries = CachedInscriptions::with_capacity(inscriptions.len());
        for inscription in inscriptions {
            let op_key = inscription.satpoint.outpoint.to_string();
            let confirmed_height = output_heights
                .get(&op_key)
                .and_then(|(height, _, _)| *height)
                .ok_or_else(invalid)?;
            if confirmed_height > anchor.height {
                return Err(invalid());
            }
            if entries
                .insert(inscription.id.clone(), inscription.clone())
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
    ) -> Option<&CachedInscriptions> {
        (self.provider == provider
            && self.network == network
            && tip
                .get(self.anchor.height)
                .is_some_and(|cp| cp.block_id() == self.anchor))
        .then_some(&self.entries)
    }
}
