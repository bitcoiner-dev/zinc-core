//! Optional, native-only continuity for the two sealed metadata caches.
//! Never part of `ZincPersistence`, a renderer payload or a signing proof.
use super::{InscriptionCache, OrdChainContext, RuneCache, ZincWallet};
use crate::ordinals::{Inscription, RuneInfo};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use bitcoin::Network;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use zeroize::Zeroizing;

const LIMIT: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Details {
    height: u32,
    hash: bitcoin::BlockHash,
    inscriptions: Vec<Inscription>,
    runes: Vec<RuneInfo>,
}

fn binding(
    network: Network,
    identity: &(String, Option<String>),
    provider: &str,
    scope: &str,
) -> Option<Vec<u8>> {
    serde_json::to_vec(&("zinc.ord-details.v1", network, identity, provider, scope)).ok()
}

impl ZincWallet {
    /// Native hosts can persist verified details with an isolated OS key.
    pub const SUPPORTS_SEALED_ORD_DETAILS: bool = true;

    /// Encrypt only metadata accepted by a successful sealed reconciliation.
    /// The native caller must use a dedicated random OS-protected profile key
    /// unavailable to the renderer. Never supply a vault or signing key.
    pub fn seal_ord_details(&self, provider: &str, scope: &str, key: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.ordinals_verified() || !self.ordinals_metadata_complete() {
            return None;
        }
        let network = self.vault_wallet.network();
        let tip = self.vault_wallet.latest_checkpoint();
        let inscriptions = self
            .verified_inscriptions
            .as_ref()
            .and_then(|cache| cache.eligible(provider, network, &tip))
            .map(|items| items.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let runes = self
            .verified_etchings
            .as_ref()
            .and_then(|cache| cache.eligible(provider, network, &tip))
            .map(|items| {
                items
                    .values()
                    .map(crate::ordinals::rune_cache::Etching::metadata)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if inscriptions.is_empty() && runes.is_empty() {
            return None;
        }
        let anchor = tip.block_id();
        let body = Zeroizing::new(
            serde_json::to_vec(&Details {
                height: anchor.height,
                hash: anchor.hash,
                inscriptions,
                runes,
            })
            .ok()?,
        );
        if body.len() > LIMIT - 28 {
            return None;
        }
        let mut iv = [0; 12];
        getrandom::getrandom(&mut iv).ok()?;
        let aad = binding(network, &self.ord_context_identity(), provider, scope)?;
        let encrypted = Aes256Gcm::new_from_slice(key)
            .ok()?
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: &body,
                    aad: &aad,
                },
            )
            .ok()?;
        let mut bytes = iv.to_vec();
        bytes.extend_from_slice(&encrypted);
        Some(bytes)
    }
}

impl OrdChainContext {
    /// Offer authenticated details to this one reconciliation only. No wallet
    /// state changes until live outputs, index height, checkpoint and current
    /// ownership all pass the normal reconciliation and apply checks.
    /// The key and scope must be resolved by trusted native code.
    pub fn open_ord_details(
        &mut self,
        provider: &str,
        scope: &str,
        key: &[u8; 32],
        bytes: &[u8],
    ) -> bool {
        self.try_details(provider, scope, key, bytes).is_some()
    }

    fn try_details(
        &mut self,
        provider: &str,
        scope: &str,
        key: &[u8; 32],
        bytes: &[u8],
    ) -> Option<()> {
        if self.etchings.is_some()
            || self.inscriptions.is_some()
            || self.observed_at.is_none()
            || !(28..=LIMIT).contains(&bytes.len())
        {
            return None;
        }
        let (iv, ciphertext) = bytes.split_at(12);
        let aad = binding(self.network, &self.identity, provider, scope)?;
        let plain = Zeroizing::new(
            Aes256Gcm::new_from_slice(key)
                .ok()?
                .decrypt(
                    &Nonce::try_from(iv).ok()?,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .ok()?,
        );
        let mut details: Details = serde_json::from_slice(&plain).ok()?;
        let anchor = self.tip.get(details.height)?.block_id();
        if anchor.hash != details.hash || anchor.height == 0 {
            return None;
        }
        details.inscriptions.retain(|i| {
            self.outputs
                .get(&i.satpoint.outpoint.to_string())
                .is_some_and(|(h, v, _)| {
                    h.is_some_and(|height| height <= anchor.height)
                        && i.value.is_none_or(|n| n == *v)
                        && i.satpoint.offset < *v
                })
        });
        let mut runes = HashMap::new();
        for info in details.runes {
            if info.mintable || runes.insert(info.id.clone(), info).is_some() {
                return None;
            }
        }
        let inscriptions = (!details.inscriptions.is_empty())
            .then(|| {
                InscriptionCache::new(
                    provider,
                    self.network,
                    anchor,
                    &details.inscriptions,
                    &self.outputs,
                )
                .map(Arc::new)
            })
            .transpose()
            .ok()?;
        let etchings = (!runes.is_empty())
            .then(|| RuneCache::new(provider, self.network, anchor, &runes).map(Arc::new))
            .transpose()
            .ok()?;
        self.inscriptions = inscriptions;
        self.etchings = etchings;
        Some(())
    }
}
