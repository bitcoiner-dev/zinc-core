//! Bounded, account-scoped display hints. Never balance/asset/signing evidence.
use crate::{
    builder::{configured_esplora_client, SyncSleeper, ZincWallet},
    wallet_watch_scope::WatchScope,
};
use esplora_client::Sleeper;
use futures_util::{
    future::{select, Either},
    stream, StreamExt, TryStreamExt,
};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
const MAX_SCRIPTS: usize = 64;
const MAX_RESPONSE: usize = 262_144;
const RESPONSE_LIMIT: usize = 50; // Esplora has no paging for this endpoint.

pub struct ActivityMempoolCapture {
    instance: Arc<()>,
    epoch: u64,
    identity: String,
    account: u64,
    scope: WatchScope,
    provider: String,
}
pub struct ActivityMempoolObservation {
    capture: ActivityMempoolCapture,
    txids: Option<Vec<String>>,
}
impl ZincWallet {
    pub fn capture_activity_mempool(&self, provider: &str) -> Option<ActivityMempoolCapture> {
        if provider.is_empty() {
            return None;
        }
        let scope = WatchScope::from_wallet(self, 0).ok()?;
        if scope.script_count() > MAX_SCRIPTS {
            return None;
        }
        let (instance, epoch) = self.idle_refresh.read_identity();
        Some(ActivityMempoolCapture {
            instance,
            epoch,
            identity: self.current_state_identity(),
            account: self.account_generation(),
            scope,
            provider: provider.trim_end_matches('/').into(),
        })
    }
    pub fn activity_mempool_result(
        &self,
        observed: ActivityMempoolObservation,
    ) -> Option<Vec<String>> {
        let capture = observed.capture;
        let (instance, epoch) = self.idle_refresh.read_identity();
        if !Arc::ptr_eq(&instance, &capture.instance)
            || epoch != capture.epoch
            || self.current_state_identity() != capture.identity
            || self.account_generation() != capture.account
            || WatchScope::from_wallet(self, 0).ok().as_ref() != Some(&capture.scope)
        {
            return None;
        }
        observed.txids
    }
}
fn parse(bytes: &[u8]) -> Result<Vec<String>, ()> {
    let rows: Vec<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| ())?;
    if rows.len() >= RESPONSE_LIMIT {
        return Err(());
    }
    rows.iter()
        .map(|row| {
            let id = row.get("txid").and_then(|value| value.as_str()).ok_or(())?;
            if id.len() != 64
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
                || row
                    .get("status")
                    .and_then(|s| s.get("confirmed"))
                    .and_then(serde_json::Value::as_bool)
                    != Some(false)
            {
                return Err(());
            }
            Ok(id.to_ascii_lowercase())
        })
        .collect()
}
impl ActivityMempoolCapture {
    pub async fn fetch(self) -> ActivityMempoolObservation {
        let read = async {
            let client = configured_esplora_client(&self.provider).map_err(|_| ())?;
            let lists: Vec<Vec<String>> =
                stream::iter(self.scope.hashes().iter().cloned().collect::<Vec<_>>())
                    .map(|hash| {
                        let client = client.clone();
                        async move {
                            // Electrum stores reversed SHA256; Esplora uses forward SHA256.
                            let digest = hex::decode(&hash).map_err(|_| ())?;
                            let hash = hex::encode(digest.into_iter().rev().collect::<Vec<_>>());
                            let bytes = client
                                .get_bounded_bytes(
                                    &format!("/scripthash/{hash}/txs/mempool"),
                                    MAX_RESPONSE,
                                )
                                .await
                                .map_err(|_| ())?
                                .ok_or(())?;
                            parse(&bytes)
                        }
                    })
                    .buffer_unordered(4)
                    .try_collect()
                    .await?;
            Ok::<_, ()>(
                lists
                    .into_iter()
                    .flatten()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>(),
            )
        };
        let txids = match select(
            Box::pin(read),
            Box::pin(SyncSleeper::sleep(Duration::from_secs(8))),
        )
        .await
        {
            Either::Left((result, _)) => result.ok(),
            Either::Right(_) => None,
        };
        ActivityMempoolObservation {
            capture: self,
            txids,
        }
    }
}
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{AddressScheme, WalletBuilder, ZincMnemonic};
    fn wallet() -> ZincWallet {
        let phrase=ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        WalletBuilder::from_mnemonic(bitcoin::Network::Regtest, &phrase)
            .with_scheme(AddressScheme::Dual)
            .build()
            .unwrap()
    }
    #[test]
    fn owned_capture_future_is_send_for_native_hosts() {
        fn requires_send<T: Send>(_: T) {}
        requires_send(
            wallet()
                .capture_activity_mempool("http://localhost:1")
                .unwrap()
                .fetch(),
        );
    }
    #[test]
    fn response_validation_and_cap_never_turn_uncertainty_into_empty() {
        let row = serde_json::json!({"txid":"a".repeat(64),"status":{"confirmed":false}});
        assert_eq!(parse(b"[]"), Ok(vec![]));
        for value in [
            serde_json::json!({}),
            serde_json::json!([{"txid":"bad","status":{"confirmed":false}}]),
            serde_json::json!([{"txid":"a".repeat(64),"status":{"confirmed":true}}]),
            serde_json::Value::Array(vec![row.clone(); 50]),
        ] {
            assert!(parse(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        assert!(parse(&serde_json::to_vec(&vec![row; 49]).unwrap()).is_ok());
    }
    #[test]
    fn observation_is_bound_to_instance_account_coverage_and_retirement() {
        let mut wallet = wallet();
        let observe = |capture| ActivityMempoolObservation {
            capture,
            txids: Some(vec![]),
        };
        let capture = wallet
            .capture_activity_mempool("http://localhost:1")
            .unwrap();
        assert_eq!(
            wallet.activity_mempool_result(observe(capture)),
            Some(vec![])
        );
        let capture = wallet
            .capture_activity_mempool("http://localhost:1")
            .unwrap();
        assert!(self::wallet()
            .activity_mempool_result(observe(capture))
            .is_none());
        let capture = wallet
            .capture_activity_mempool("http://localhost:1")
            .unwrap();
        wallet.next_taproot_address().unwrap();
        wallet.next_taproot_address().unwrap();
        assert!(wallet.activity_mempool_result(observe(capture)).is_none());
        let capture = wallet
            .capture_activity_mempool("http://localhost:1")
            .unwrap();
        wallet.clear_idle_refresh();
        assert!(wallet.activity_mempool_result(observe(capture)).is_none());
    }
    #[test]
    fn oversized_scope_requires_full_refresh_instead_of_partial_mempool_coverage() {
        let mut wallet = wallet();
        while WatchScope::from_wallet(&wallet, 0).unwrap().script_count() < 64 {
            wallet.next_taproot_address().unwrap();
        }
        assert!(wallet
            .capture_activity_mempool("http://localhost:1")
            .is_some());
        wallet.next_taproot_address().unwrap();
        assert!(wallet
            .capture_activity_mempool("http://localhost:1")
            .is_none());
        assert!(wallet.capture_activity_mempool("").is_none());
    }
    #[tokio::test]
    async fn queries_every_role_deduplicates_and_fails_closed_on_one_bad_role() {
        let mut server = mockito::Server::new_async().await;
        let _pacing = crate::backend_pacing::test_scope::isolate(&server.url());
        let wallet = wallet();
        let scope = WatchScope::from_wallet(&wallet, 0).unwrap();
        assert_eq!(scope.script_count(), 2);
        let hashes: Vec<String> = scope
            .hashes()
            .iter()
            .map(|h| {
                hex::encode(
                    hex::decode(h)
                        .unwrap()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        for bad in [false, true] {
            let mocks:Vec<_>=hashes.iter().enumerate().map(|(index,hash)|server.mock("GET",format!("/scripthash/{hash}/txs/mempool").as_str())
                .with_status(if bad&&index==1{503}else{200})
                .with_body(serde_json::json!([{"txid":"a".repeat(64),"status":{"confirmed":false}}]).to_string()).expect(1).create()).collect();
            let result = wallet.activity_mempool_result(
                wallet
                    .capture_activity_mempool(&server.url())
                    .unwrap()
                    .fetch()
                    .await,
            );
            if bad {
                assert!(result.is_none());
            } else {
                assert_eq!(result, Some(vec!["a".repeat(64)]));
            }
            for mock in mocks {
                mock.assert();
            }
        }
    }
}
