//! Discovery group lookup: "has any address in this group been used?".
//!
//! Used by restore search and hosted account discovery on reviewed backends.
//! Current-state sync, balances, Activity, and inscriptions never call it. It
//! reads no history, balance or count, so an address with a very long history
//! costs the same as an unused one. A failed or malformed answer is always an
//! error and never means "no activity".

use crate::backend_error::{
    BackendDependencyV1, BackendFailureCategoryV1, BackendFailureV1, BackendOperationV1,
};
use crate::builder::SyncSleeper;
use esplora_client::Sleeper;
use std::time::Duration;

/// `mempool/electrs` rejects larger groups.
pub const RESTORE_BATCH_MAX_ADDRESSES: usize = 300;
/// Long enough for a slow connection; a group answers well under a second on a healthy backend.
pub const RESTORE_BATCH_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const QUALIFIED_ESPLORA_URLS: [&str; 1] = ["https://esplora.zincwallet.app"];

/// The routes are `mempool/electrs` extensions, and unparsable entries are
/// silently dropped by them. Support is therefore declared for reviewed hosted
/// backends and never probed or inferred from a response.
#[must_use]
pub fn restore_batch_lookup_supported(esplora_url: &str) -> bool {
    QUALIFIED_ESPLORA_URLS.contains(&esplora_url.trim().trim_end_matches('/'))
}

/// Which history answers the question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreActivityScope {
    /// Chain only, with a small response. The normal search.
    Confirmed,
    /// Mempool and chain. Reserved for rechecking a wallet that looks empty.
    ConfirmedAndUnconfirmed,
}

impl RestoreActivityScope {
    /// Parse the value crossing the WASM boundary.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "confirmed" => Some(Self::Confirmed),
            "confirmed-and-unconfirmed" => Some(Self::ConfirmedAndUnconfirmed),
            _ => None,
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Confirmed => "/addresses/txs/summary?max_txs=1",
            Self::ConfirmedAndUnconfirmed => "/addresses/txs?max_txs=1",
        }
    }
}

fn failure(category: BackendFailureCategoryV1, code: &str) -> BackendFailureV1 {
    BackendFailureV1::new(
        BackendDependencyV1::Esplora,
        BackendOperationV1::Sync,
        category,
    )
    .with_upstream_code(code)
}

async fn read_group(
    client: &reqwest::Client,
    url: String,
    addresses: &[String],
) -> Result<bool, BackendFailureV1> {
    let transport = |error: &reqwest::Error| {
        BackendFailureV1::from_reqwest(
            error,
            BackendDependencyV1::Esplora,
            BackendOperationV1::Sync,
        )
        .with_upstream_code("restore_batch_transport")
    };
    let response = crate::backend_pacing::send_background(client.post(url).json(addresses))
        .await
        .map_err(|error| transport(&error))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok());
        return Err(BackendFailureV1::from_http_status(
            BackendDependencyV1::Esplora,
            BackendOperationV1::Sync,
            status,
            retry_after,
        )
        .with_upstream_code("restore_batch_http"));
    }
    let invalid = || {
        BackendFailureV1::invalid_response(BackendDependencyV1::Esplora, BackendOperationV1::Sync)
            .with_upstream_code("restore_batch_invalid_response")
    };
    let body = response
        .json::<serde_json::Value>()
        .await
        .map_err(|_| invalid())?;
    body.as_array()
        .map(|items| !items.is_empty())
        .ok_or_else(invalid)
}

/// Ask one question about one group through Core's shared origin pacing.
///
/// # Errors
/// Returns a redacted backend failure for any transport error, timeout, HTTP
/// error or malformed body, and for a group outside the supported size.
pub async fn restore_group_has_activity(
    client: &reqwest::Client,
    esplora_url: &str,
    addresses: &[String],
    scope: RestoreActivityScope,
    timeout: Duration,
) -> Result<bool, BackendFailureV1> {
    if addresses.is_empty() || addresses.len() > RESTORE_BATCH_MAX_ADDRESSES {
        return Err(failure(
            BackendFailureCategoryV1::Unknown,
            "restore_batch_group_size",
        ));
    }
    let url = format!("{}{}", esplora_url.trim_end_matches('/'), scope.path());
    let read = read_group(client, url, addresses);
    let timer = SyncSleeper::sleep(timeout);
    futures_util::pin_mut!(read);
    futures_util::pin_mut!(timer);
    match futures_util::future::select(read, timer).await {
        futures_util::future::Either::Left((result, _)) => result,
        futures_util::future::Either::Right(_) => Err(failure(
            BackendFailureCategoryV1::Timeout,
            "restore_batch_timeout",
        )),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    fn group() -> Vec<String> {
        vec!["bc1qfirst".to_string(), "bc1qsecond".to_string()]
    }

    #[test]
    fn support_is_declared_for_the_hosted_mainnet_backend_only() {
        assert!(restore_batch_lookup_supported(
            "https://esplora.zincwallet.app"
        ));
        assert!(restore_batch_lookup_supported(
            "https://esplora.zincwallet.app/"
        ));
        for url in [
            "https://esplora-signet.zincwallet.app",
            "https://esplora-regtest.zincwallet.app",
            "https://blockstream.info/api",
            "https://mempool.space/api",
            "http://esplora.zincwallet.app",
            "https://esplora.zincwallet.app.example.com",
            "",
        ] {
            assert!(!restore_batch_lookup_supported(url), "{url}");
        }
    }

    #[test]
    fn scope_parsing_is_closed() {
        assert_eq!(
            RestoreActivityScope::parse("confirmed"),
            Some(RestoreActivityScope::Confirmed)
        );
        assert_eq!(
            RestoreActivityScope::parse("confirmed-and-unconfirmed"),
            Some(RestoreActivityScope::ConfirmedAndUnconfirmed)
        );
        assert_eq!(RestoreActivityScope::parse(""), None);
        assert_eq!(RestoreActivityScope::parse("unconfirmed"), None);
    }

    #[tokio::test]
    async fn empty_and_used_groups_are_read_from_the_route_for_their_scope() {
        let mut server = mockito::Server::new_async().await;
        let summary = server
            .mock("POST", "/addresses/txs/summary?max_txs=1")
            .match_header("content-type", "application/json")
            .match_body(mockito::Matcher::JsonString(
                r#"["bc1qfirst","bc1qsecond"]"#.into(),
            ))
            .with_body("[]")
            .create_async()
            .await;
        let mempool = server
            .mock("POST", "/addresses/txs?max_txs=1")
            .with_body(r#"[{"txid":"used"}]"#)
            .create_async()
            .await;
        let client = reqwest::Client::new();
        let url = server.url();
        assert!(!restore_group_has_activity(
            &client,
            &url,
            &group(),
            RestoreActivityScope::Confirmed,
            WAIT
        )
        .await
        .unwrap());
        assert!(restore_group_has_activity(
            &client,
            &url,
            &group(),
            RestoreActivityScope::ConfirmedAndUnconfirmed,
            WAIT
        )
        .await
        .unwrap());
        summary.assert_async().await;
        mempool.assert_async().await;
    }

    #[tokio::test]
    async fn every_bad_answer_is_an_error_and_never_means_no_activity() {
        for (status, body) in [
            (500, "[]"),
            (429, "[]"),
            (404, "[]"),
            (422, "body too long"),
            (200, "{}"),
            (200, "null"),
            (200, "not json"),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _mock = server
                .mock("POST", "/addresses/txs/summary?max_txs=1")
                .with_status(status)
                .with_body(body)
                .create_async()
                .await;
            let result = restore_group_has_activity(
                &reqwest::Client::new(),
                &server.url(),
                &group(),
                RestoreActivityScope::Confirmed,
                WAIT,
            )
            .await;
            assert!(result.is_err(), "{status} {body}");
        }
    }

    #[tokio::test]
    async fn a_silent_backend_times_out_instead_of_stalling_the_search() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let _hold = tokio::spawn(async move {
            let _connection = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let error = restore_group_has_activity(
            &reqwest::Client::new(),
            &url,
            &group(),
            RestoreActivityScope::Confirmed,
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.category, BackendFailureCategoryV1::Timeout));
    }

    #[tokio::test]
    async fn group_size_limits_fail_without_a_request() {
        let client = reqwest::Client::new();
        for addresses in [
            Vec::new(),
            vec!["bc1q".to_string(); RESTORE_BATCH_MAX_ADDRESSES + 1],
        ] {
            assert!(restore_group_has_activity(
                &client,
                "http://127.0.0.1:9",
                &addresses,
                RestoreActivityScope::Confirmed,
                WAIT
            )
            .await
            .is_err());
        }
    }
}
