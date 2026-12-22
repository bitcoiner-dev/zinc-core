// Bitcoin Dev Kit
// Written in 2020 by Alekos Filini <alekos.filini@gmail.com>
//
// Copyright (c) 2020-2025 Bitcoin Dev Kit Developers
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Esplora by way of `reqwest` HTTP client.

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::block::Header as BlockHeader;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::consensus::{deserialize, serialize, Decodable};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Address, Block, BlockHash, MerkleBlock, Script, Transaction, Txid};

#[allow(unused_imports)]
use log::{debug, error, info, trace};

use reqwest::{header, Body, Client, Response};

use crate::{
    AddressStats, BlockInfo, BlockStatus, BlockSummary, Builder, Error, MempoolRecentTx,
    MempoolStats, MerkleProof, OutputStatus, ScriptHashStats, SubmitPackageResult, Tx, TxStatus,
    Utxo, BASE_BACKOFF_MILLIS, RETRYABLE_ERROR_CODES,
};

type ReadSnapshot = (HashMap<Txid, Tx>, HashMap<(Txid, u64), OutputStatus>);

/// Maximum number of transaction IDs accepted by mempool/Electrs
/// `GET /txs/outspends?txids=...` in a single request.
pub const MAX_OUTSPENDS_BATCH_IDS: usize = 50;

/// An async client for interacting with an Esplora API server.
#[derive(Debug, Clone)]
pub struct AsyncClient<S = DefaultSleeper> {
    /// The URL of the Esplora Server.
    url: String,
    /// The inner [`reqwest::Client`] to make HTTP requests.
    client: Client,
    // Built from the same transport policy, differing only in Cache-Control.
    // Opaque from_client transports deliberately have no cacheable companion.
    funding_body_client: Option<Client>,
    // Provenance, not URL inference: rebuilding requests is forbidden for
    // opaque/custom proxy/auth/cache transports. Only ordinary URL clients
    // can participate in the optional periodic display probe.
    default_transport: bool,
    /// Number of times to retry a request
    max_retries: usize,
    // Read evidence is owned by one current-state operation, never a durable cache.
    read_snapshot: Option<Arc<ReadSnapshot>>,
    /// Marker for the type of sleeper used
    marker: PhantomData<S>,
}

impl<S: Sleeper> AsyncClient<S> {
    /// Build an [`AsyncClient`] from a [`Builder`].
    pub fn from_builder(builder: Builder) -> Result<Self, Error> {
        let build_client = |cacheable_body: bool| -> Result<Client, Error> {
            let client_builder = Client::builder();
            #[cfg(not(target_arch = "wasm32"))]
            let mut client_builder = client_builder;
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(proxy) = &builder.proxy {
                client_builder = client_builder.proxy(reqwest::Proxy::all(proxy)?);
            }
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(timeout) = builder.timeout {
                client_builder = client_builder.timeout(core::time::Duration::from_secs(timeout));
            }
            let mut headers = header::HeaderMap::new();
            for (k, v) in &builder.headers {
                if cacheable_body
                    && k.eq_ignore_ascii_case("cache-control")
                    && v.trim().eq_ignore_ascii_case("no-cache")
                {
                    continue;
                }
                let header_name = header::HeaderName::from_lowercase(k.to_lowercase().as_bytes())
                    .map_err(|_| Error::InvalidHttpHeaderName(k.clone()))?;
                let header_value = header::HeaderValue::from_str(v)
                    .map_err(|_| Error::InvalidHttpHeaderValue(v.clone()))?;
                headers.insert(header_name, header_value);
            }
            client_builder
                .default_headers(headers)
                .build()
                .map_err(Error::Reqwest)
        };
        let default_transport = builder.proxy.is_none()
            && builder.timeout.is_none_or(|timeout| timeout == 20)
            && builder.headers.iter().all(|(key, value)| {
                key.eq_ignore_ascii_case("cache-control")
                    && value.trim().eq_ignore_ascii_case("no-cache")
            })
            && reqwest::Url::parse(&builder.base_url)
                .is_ok_and(|url| url.username().is_empty() && url.password().is_none());
        // Only share the standard native 20s transports. Keep the exact
        // header policy in the pool key. Opaque clients, proxies, credentials,
        // custom headers and nonstandard timeouts stay operation-local.
        #[cfg(not(target_arch = "wasm32"))]
        let clients = if default_transport
            && builder.timeout == Some(20)
            && (builder.headers.is_empty()
                || (builder.headers.len() == 1
                    && builder.headers.values().all(|value| value == "no-cache")))
        {
            use std::sync::OnceLock;
            static ORDINARY: OnceLock<Client> = OnceLock::new();
            static REVALIDATE: OnceLock<Client> = OnceLock::new();
            let pooled = |slot: &OnceLock<Client>, body| -> Result<Client, Error> {
                if let Some(client) = slot.get() {
                    return Ok(client.clone());
                }
                // Construction is fallible. Do not cache errors.
                let client = build_client(body)?;
                Ok(slot.get_or_init(|| client).clone())
            };
            let plain = pooled(&ORDINARY, true)?;
            let fresh = if builder.headers.is_empty() {
                plain.clone()
            } else {
                pooled(&REVALIDATE, false)?
            };
            (fresh, plain)
        } else {
            (build_client(false)?, build_client(true)?)
        };
        #[cfg(target_arch = "wasm32")]
        let clients = (build_client(false)?, build_client(true)?);
        let (client, funding_body_client) = clients;
        Ok(AsyncClient {
            url: builder.base_url,
            client,
            funding_body_client: Some(funding_body_client),
            default_transport,
            max_retries: builder.max_retries,
            read_snapshot: None,
            marker: PhantomData,
        })
    }

    /// Build an [`AsyncClient`] from a [`Client`].
    pub fn from_client(url: String, client: Client) -> Self {
        AsyncClient {
            url,
            client,
            funding_body_client: None,
            default_transport: false,
            max_retries: crate::DEFAULT_MAX_RETRIES,
            read_snapshot: None,
            marker: PhantomData,
        }
    }

    /// Make an HTTP GET request to given URL, deserializing to any `T` that
    /// implement [`bitcoin::consensus::Decodable`].
    ///
    /// It should be used when requesting Esplora endpoints that can be directly
    /// deserialized to native `rust-bitcoin` types, which implements
    /// [`bitcoin::consensus::Decodable`] from `&[u8]`.
    ///
    /// # Errors
    ///
    /// This function will return an error either from the HTTP client, or the
    /// [`bitcoin::consensus::Decodable`] deserialization.
    async fn get_response<T: Decodable>(&self, path: &str) -> Result<T, Error> {
        let url = format!("{}{}", self.url, path);
        let response = self.get_with_retry(&url).await?;

        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }

        Ok(deserialize::<T>(&response.bytes().await?)?)
    }

    /// Make an HTTP GET request to given URL, deserializing to `Option<T>`.
    ///
    /// It uses [`AsyncEsploraClient::get_response`] internally.
    ///
    /// See [`AsyncEsploraClient::get_response`] above for full documentation.
    async fn get_opt_response<T: Decodable>(&self, path: &str) -> Result<Option<T>, Error> {
        match self.get_response::<T>(path).await {
            Ok(res) => Ok(Some(res)),
            Err(Error::HttpResponse { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Make an HTTP GET request to given URL, deserializing to any `T` that
    /// implements [`serde::de::DeserializeOwned`].
    ///
    /// It should be used when requesting Esplora endpoints that have a specific
    /// defined API, mostly defined in [`crate::api`].
    ///
    /// # Errors
    ///
    /// This function will return an error either from the HTTP client, or the
    /// [`serde::de::DeserializeOwned`] deserialization.
    async fn get_response_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, Error> {
        let url = format!("{}{}", self.url, path);
        let response = self.get_with_retry(&url).await?;

        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }

        response.json::<T>().await.map_err(Error::Reqwest)
    }

    /// Make an HTTP GET request to given URL, deserializing to `Option<T>`.
    ///
    /// It uses [`AsyncEsploraClient::get_response_json`] internally.
    ///
    /// See [`AsyncEsploraClient::get_response_json`] above for full
    /// documentation.
    async fn get_opt_response_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<Option<T>, Error> {
        match self.get_response_json(url).await {
            Ok(res) => Ok(Some(res)),
            Err(Error::HttpResponse { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Make an HTTP GET request to given URL, deserializing to any `T` that
    /// implements [`bitcoin::consensus::Decodable`].
    ///
    /// It should be used when requesting Esplora endpoints that are expected
    /// to return a hex string decodable to native `rust-bitcoin` types which
    /// implement [`bitcoin::consensus::Decodable`] from `&[u8]`.
    ///
    /// # Errors
    ///
    /// This function will return an error either from the HTTP client, or the
    /// [`bitcoin::consensus::Decodable`] deserialization.
    async fn get_response_hex<T: Decodable>(&self, path: &str) -> Result<T, Error> {
        let url = format!("{}{}", self.url, path);
        let response = self.get_with_retry(&url).await?;

        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }

        let hex_str = response.text().await?;
        Ok(deserialize(&Vec::from_hex(&hex_str)?)?)
    }

    /// Make an HTTP GET request to given URL, deserializing to `Option<T>`.
    ///
    /// It uses [`AsyncEsploraClient::get_response_hex`] internally.
    ///
    /// See [`AsyncEsploraClient::get_response_hex`] above for full
    /// documentation.
    async fn get_opt_response_hex<T: Decodable>(&self, path: &str) -> Result<Option<T>, Error> {
        match self.get_response_hex(path).await {
            Ok(res) => Ok(Some(res)),
            Err(Error::HttpResponse { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Make an HTTP GET request to given URL, deserializing to `String`.
    ///
    /// It should be used when requesting Esplora endpoints that can return
    /// `String` formatted data that can be parsed downstream.
    ///
    /// # Errors
    ///
    /// This function will return an error either from the HTTP client.
    async fn get_response_text(&self, path: &str) -> Result<String, Error> {
        let url = format!("{}{}", self.url, path);
        let response = self.get_with_retry(&url).await?;

        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }

        Ok(response.text().await?)
    }

    /// Make an HTTP GET request to given URL, deserializing to `Option<T>`.
    ///
    /// It uses [`AsyncEsploraClient::get_response_text`] internally.
    ///
    /// See [`AsyncEsploraClient::get_response_text`] above for full
    /// documentation.
    async fn get_opt_response_text(&self, path: &str) -> Result<Option<String>, Error> {
        match self.get_response_text(path).await {
            Ok(s) => Ok(Some(s)),
            Err(Error::HttpResponse { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Make an HTTP POST request to given URL, converting any `T` that
    /// implement [`Into<Body>`] and setting query parameters, if any.
    ///
    /// # Errors
    ///
    /// This function will return an error either from the HTTP client, or the
    /// response's [`serde_json`] deserialization.
    async fn post_request_bytes<T: Into<Body>>(
        &self,
        path: &str,
        body: T,
        query_params: Option<HashSet<(&str, String)>>,
    ) -> Result<Response, Error> {
        let url: String = format!("{}{}", self.url, path);
        let mut request = self.client.post(&url).body(body);

        for param in query_params.unwrap_or_default() {
            request = request.query(&param);
        }

        S::before_request(&url).await;
        let response = request.send().await?;
        S::after_response(
            &url,
            response.status().as_u16(),
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
        );

        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }

        Ok(response)
    }

    /// Get a [`Transaction`] option given its [`Txid`]
    pub async fn get_tx(&self, txid: &Txid) -> Result<Option<Transaction>, Error> {
        self.get_opt_response(&format!("/tx/{txid}/raw")).await
    }

    /// Read a small operation-scoped response with a hard streamed byte budget.
    /// This also bounds error bodies and responses without Content-Length.
    pub async fn get_bounded_bytes(
        &self,
        path: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, Error> {
        use futures_util::StreamExt;
        let response = self
            .get_with_retry(&format!("{}{}", self.url, path))
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: "bounded chain observation failed".into(),
            });
        }
        if response
            .content_length()
            .is_some_and(|size| size > limit as u64)
        {
            return Err(Error::InvalidResponse);
        }
        let mut chunks = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            if chunk.len() > limit.saturating_sub(bytes.len()) {
                return Err(Error::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    /// Get a [`Transaction`] given its [`Txid`].
    pub async fn get_tx_no_opt(&self, txid: &Txid) -> Result<Transaction, Error> {
        match self.get_tx(txid).await {
            Ok(Some(tx)) => Ok(tx),
            Ok(None) => Err(Error::TransactionNotFound(*txid)),
            Err(e) => Err(e),
        }
    }

    /// Get a [`Txid`] of a transaction given its index in a block with a given
    /// hash.
    pub async fn get_txid_at_block_index(
        &self,
        block_hash: &BlockHash,
        index: usize,
    ) -> Result<Option<Txid>, Error> {
        match self
            .get_opt_response_text(&format!("/block/{block_hash}/txid/{index}"))
            .await?
        {
            Some(s) => Ok(Some(Txid::from_str(&s).map_err(Error::HexToArray)?)),
            None => Ok(None),
        }
    }

    /// Get the status of a [`Transaction`] given its [`Txid`].
    pub async fn get_tx_status(&self, txid: &Txid) -> Result<TxStatus, Error> {
        self.get_response_json(&format!("/tx/{txid}/status")).await
    }

    /// Get transaction info given its [`Txid`].
    pub async fn get_tx_info(&self, txid: &Txid) -> Result<Option<Tx>, Error> {
        if let Some(snapshot) = &self.read_snapshot {
            if let Some(tx) = snapshot.0.get(txid) {
                return Ok(Some(tx.clone()));
            }
        }
        self.get_opt_response_json(&format!("/tx/{txid}")).await
    }

    /// Get the spend status of a [`Transaction`]'s outputs, given its [`Txid`].
    pub async fn get_tx_outspends(&self, txid: &Txid) -> Result<Vec<OutputStatus>, Error> {
        self.get_response_json(&format!("/tx/{txid}/outspends"))
            .await
    }

    /// Read a bounded public mempool/Electrs outspend batch. Call only for a
    /// deliberately selected capable provider; errors never fall back or replay.
    pub async fn get_outspends_batch(
        &self,
        txids: &[Txid],
    ) -> Result<Vec<Vec<OutputStatus>>, Error> {
        const LIMIT: usize = 1024 * 1024;
        if txids.is_empty()
            || txids.len() > MAX_OUTSPENDS_BATCH_IDS
            || txids.iter().collect::<HashSet<_>>().len() != txids.len()
        {
            return Err(Error::InvalidResponse);
        }
        let ids = txids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let once = Self {
            url: self.url.clone(),
            client: self.client.clone(),
            funding_body_client: self.funding_body_client.clone(),
            default_transport: self.default_transport,
            max_retries: 0,
            read_snapshot: None,
            marker: PhantomData,
        };
        let response = once
            .get_with_retry_policy(&format!("{}/txs/outspends?txids={ids}", self.url), true)
            .await?;
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: "outspend batch failed".into(),
            });
        }
        let bytes = Self::bounded_bytes(response, LIMIT).await?;
        let result: Vec<Vec<OutputStatus>> =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
        if result.len() != txids.len() {
            return Err(Error::InvalidResponse);
        }
        Ok(result)
    }

    async fn bounded_bytes(response: Response, limit: usize) -> Result<Vec<u8>, Error> {
        if response.content_length().is_some_and(|n| n > limit as u64) {
            return Err(Error::InvalidResponse);
        }
        // Bound decoded/chunked bodies as well as Content-Length on native/WASM.
        use futures_util::StreamExt;
        let mut chunks = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            if chunk.len() > limit - bytes.len() {
                return Err(Error::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    /// A fresh, positive spend observation for current-output sync. Never
    /// satisfy this read from a previously supplied snapshot or browser cache.
    pub async fn fresh_output_status(
        &self,
        txid: &Txid,
        index: u32,
    ) -> Result<OutputStatus, Error> {
        let url = format!("{}/tx/{txid}/outspend/{index}", self.url);
        let response = self.get_with_retry_policy(&url, true).await?;
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: "outspend read failed".into(),
            });
        }
        let bytes = Self::bounded_bytes(response, 16 * 1024).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
    }

    /// Decode one remote funding body with a hard wire and decoded byte
    /// ceiling. The caller authenticates its identity and supplies live status.
    pub async fn funding_body(&self, id: &Txid) -> Result<Tx, Error> {
        let response = self
            .get_with_retry(&format!("{}/tx/{id}", self.url))
            .await?;
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: "funding body read failed".into(),
            });
        }
        let bytes = Self::bounded_bytes(response, 16 * 1024 * 1024).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
    }

    /// Whether this client's builder provenance permits the optional probe to
    /// recreate ordinary URL transport. False for opaque clients or custom
    /// proxy, authentication, cache, header or timeout policy.
    pub fn supports_default_transport(&self) -> bool {
        self.default_transport
    }

    /// A single-attempt companion for immutable funding transaction bodies only.
    /// Keeps proxy, timeout and authentication settings. If constructed from an
    /// opaque Reqwest client, preserve it unchanged instead of guessing its
    /// transport policy. Mutable routes must use the original client.
    pub fn for_funding_bodies(&self) -> Self
    where
        S: Clone,
    {
        let mut companion = self.clone();
        companion.client = self
            .funding_body_client
            .clone()
            .unwrap_or_else(|| self.client.clone());
        companion.max_retries = 0;
        companion.read_snapshot = None;
        companion
    }

    /// Supply fresh read evidence to BDK for this operation alone. This clone
    /// must not be persisted or reused by a later synchronization.
    pub fn with_read_snapshot(
        &self,
        txs: HashMap<Txid, Tx>,
        statuses: HashMap<(Txid, u64), OutputStatus>,
    ) -> Self
    where
        S: Clone,
    {
        let mut client = self.clone();
        client.read_snapshot = Some(Arc::new((txs, statuses)));
        client
    }

    /// Get a [`BlockHeader`] given a particular block hash.
    pub async fn get_header_by_hash(&self, block_hash: &BlockHash) -> Result<BlockHeader, Error> {
        self.get_response_hex(&format!("/block/{block_hash}/header"))
            .await
    }

    /// Get the [`BlockStatus`] given a particular [`BlockHash`].
    pub async fn get_block_status(&self, block_hash: &BlockHash) -> Result<BlockStatus, Error> {
        self.get_response_json(&format!("/block/{block_hash}/status"))
            .await
    }

    /// Get a [`Block`] given a particular [`BlockHash`].
    pub async fn get_block_by_hash(&self, block_hash: &BlockHash) -> Result<Option<Block>, Error> {
        self.get_opt_response(&format!("/block/{block_hash}/raw"))
            .await
    }

    /// Get a merkle inclusion proof for a [`Transaction`] with the given
    /// [`Txid`].
    pub async fn get_merkle_proof(&self, tx_hash: &Txid) -> Result<Option<MerkleProof>, Error> {
        self.get_opt_response_json(&format!("/tx/{tx_hash}/merkle-proof"))
            .await
    }

    /// Get a [`MerkleBlock`] inclusion proof for a [`Transaction`] with the
    /// given [`Txid`].
    pub async fn get_merkle_block(&self, tx_hash: &Txid) -> Result<Option<MerkleBlock>, Error> {
        self.get_opt_response_hex(&format!("/tx/{tx_hash}/merkleblock-proof"))
            .await
    }

    /// Get the spending status of an output given a [`Txid`] and the output
    /// index.
    pub async fn get_output_status(
        &self,
        txid: &Txid,
        index: u64,
    ) -> Result<Option<OutputStatus>, Error> {
        if let Some(snapshot) = &self.read_snapshot {
            if let Some(status) = snapshot.1.get(&(*txid, index)) {
                return Ok(Some(status.clone()));
            }
        }
        self.get_opt_response_json(&format!("/tx/{txid}/outspend/{index}"))
            .await
    }

    /// Broadcast a [`Transaction`] to Esplora.
    pub async fn broadcast(&self, transaction: &Transaction) -> Result<(), Error> {
        let body = serialize::<Transaction>(transaction).to_lower_hex_string();
        match self.post_request_bytes("/tx", body, None).await {
            Ok(_resp) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Broadcast a package of [`Transaction`]s to Esplora.
    ///
    /// If `maxfeerate` is provided, any transaction whose
    /// fee is higher will be rejected.
    ///
    /// If `maxburnamount` is provided, any transaction
    /// with higher provably unspendable outputs amount
    /// will be rejected.
    pub async fn submit_package(
        &self,
        transactions: &[Transaction],
        maxfeerate: Option<f64>,
        maxburnamount: Option<f64>,
    ) -> Result<SubmitPackageResult, Error> {
        let mut queryparams = HashSet::<(&str, String)>::new();
        if let Some(maxfeerate) = maxfeerate {
            queryparams.insert(("maxfeerate", maxfeerate.to_string()));
        }
        if let Some(maxburnamount) = maxburnamount {
            queryparams.insert(("maxburnamount", maxburnamount.to_string()));
        }

        let serialized_txs = transactions
            .iter()
            .map(|tx| serialize_hex(&tx))
            .collect::<Vec<_>>();

        let response = self
            .post_request_bytes(
                "/txs/package",
                serde_json::to_string(&serialized_txs).unwrap_or_default(),
                Some(queryparams),
            )
            .await?;

        Ok(response.json::<SubmitPackageResult>().await?)
    }

    /// Get the current height of the blockchain tip
    pub async fn get_height(&self) -> Result<u32, Error> {
        self.get_response_text("/blocks/tip/height")
            .await
            .map(|height| u32::from_str(&height).map_err(Error::Parsing))?
    }

    /// Get the [`BlockHash`] of the current blockchain tip.
    pub async fn get_tip_hash(&self) -> Result<BlockHash, Error> {
        self.get_response_text("/blocks/tip/hash")
            .await
            .map(|block_hash| BlockHash::from_str(&block_hash).map_err(Error::HexToArray))?
    }

    /// Get the [`BlockHash`] of a specific block height
    pub async fn get_block_hash(&self, block_height: u32) -> Result<BlockHash, Error> {
        self.get_response_text(&format!("/block-height/{block_height}"))
            .await
            .map(|block_hash| BlockHash::from_str(&block_hash).map_err(Error::HexToArray))?
    }

    /// Get information about a specific address, includes confirmed balance and transactions in
    /// the mempool.
    pub async fn get_address_stats(&self, address: &Address) -> Result<AddressStats, Error> {
        let path = format!("/address/{address}");
        self.get_response_json(&path).await
    }

    /// Get statistics about a particular [`Script`] hash's confirmed and mempool transactions.
    pub async fn get_scripthash_stats(&self, script: &Script) -> Result<ScriptHashStats, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = format!("/scripthash/{script_hash}");
        self.get_response_json(&path).await
    }

    /// Get current script statistics without consulting or populating a transport cache.
    /// Suitable for negative current-state proofs; callers must validate both summaries.
    pub async fn get_scripthash_stats_fresh(
        &self,
        script: &Script,
    ) -> Result<ScriptHashStats, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let url = format!("{}/scripthash/{script_hash}", self.url);
        let response = self.get_with_retry_policy(&url, true).await?;
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: response.text().await?,
            });
        }
        response
            .json::<ScriptHashStats>()
            .await
            .map_err(Error::Reqwest)
    }

    /// Get transaction history for the specified address, sorted with newest first.
    ///
    /// Returns up to 50 mempool transactions plus the first 25 confirmed transactions.
    /// More can be requested by specifying the last txid seen by the previous query.
    pub async fn get_address_txs(
        &self,
        address: &Address,
        last_seen: Option<Txid>,
    ) -> Result<Vec<Tx>, Error> {
        let path = match last_seen {
            Some(last_seen) => format!("/address/{address}/txs/chain/{last_seen}"),
            None => format!("/address/{address}/txs"),
        };

        self.get_response_json(&path).await
    }

    /// Get mempool [`Transaction`]s for the specified [`Address`], sorted with newest first.
    pub async fn get_mempool_address_txs(&self, address: &Address) -> Result<Vec<Tx>, Error> {
        let path = format!("/address/{address}/txs/mempool");

        self.get_response_json(&path).await
    }

    /// Get transaction history for the specified address/scripthash,
    /// sorted with newest first. Returns 25 transactions per page.
    /// More can be requested by specifying the last txid seen by the previous
    /// query.
    pub async fn scripthash_txs(
        &self,
        script: &Script,
        last_seen: Option<Txid>,
    ) -> Result<Vec<Tx>, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = match last_seen {
            Some(last_seen) => format!("/scripthash/{script_hash:x}/txs/chain/{last_seen}"),
            None => format!("/scripthash/{script_hash:x}/txs"),
        };

        self.get_response_json(&path).await
    }

    /// Get mempool [`Transaction`] history for the
    /// specified [`Script`] hash, sorted with newest first.
    pub async fn get_mempool_scripthash_txs(&self, script: &Script) -> Result<Vec<Tx>, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = format!("/scripthash/{script_hash:x}/txs/mempool");

        self.get_response_json(&path).await
    }

    /// Get one confirmed-history page without relying on the provider-specific
    /// mixed mempool/chain first-page limit. Never follows the cursor itself.
    pub async fn scripthash_txs_chain(
        &self,
        script: &Script,
        last_seen: Option<Txid>,
    ) -> Result<Vec<Tx>, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = match last_seen {
            Some(last_seen) => format!("/scripthash/{script_hash:x}/txs/chain/{last_seen}"),
            None => format!("/scripthash/{script_hash:x}/txs/chain"),
        };
        self.get_response_json(&path).await
    }

    /// Like [`Self::scripthash_txs_chain`], bounding decoded response bytes to
    /// prevent oversized pages from exhausting memory on native or WASM hosts.
    pub async fn scripthash_txs_chain_bounded(
        &self,
        script: &Script,
        last_seen: Option<Txid>,
        max_bytes: usize,
    ) -> Result<Vec<Tx>, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = match last_seen {
            Some(last_seen) => format!("/scripthash/{script_hash:x}/txs/chain/{last_seen}"),
            None => format!("/scripthash/{script_hash:x}/txs/chain"),
        };
        let response = self
            .get_with_retry(&format!("{}{path}", self.url))
            .await?;
        if !response.status().is_success() {
            return Err(Error::HttpResponse {
                status: response.status().as_u16(),
                message: "scripthash chain txs read failed".into(),
            });
        }
        let bytes = Self::bounded_bytes(response, max_bytes).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
    }

    /// Get statistics about the mempool.
    pub async fn get_mempool_stats(&self) -> Result<MempoolStats, Error> {
        self.get_response_json("/mempool").await
    }

    /// Get a list of the last 10 [`Transaction`]s to enter the mempool.
    pub async fn get_mempool_recent_txs(&self) -> Result<Vec<MempoolRecentTx>, Error> {
        self.get_response_json("/mempool/recent").await
    }

    /// Get the full list of [`Txid`]s in the mempool.
    ///
    /// The order of the [`Txid`]s is arbitrary.
    pub async fn get_mempool_txids(&self) -> Result<Vec<Txid>, Error> {
        self.get_response_json("/mempool/txids").await
    }

    /// Get a map where the key is the confirmation target (in number of
    /// blocks) and the value is the estimated feerate (in sat/vB).
    pub async fn get_fee_estimates(&self) -> Result<HashMap<u16, f64>, Error> {
        self.get_response_json("/fee-estimates").await
    }

    /// Get a summary about a [`Block`], given its [`BlockHash`].
    pub async fn get_block_info(&self, blockhash: &BlockHash) -> Result<BlockInfo, Error> {
        let path = format!("/block/{blockhash}");

        self.get_response_json(&path).await
    }

    /// Get all [`Txid`]s that belong to a [`Block`] identified by it's [`BlockHash`].
    pub async fn get_block_txids(&self, blockhash: &BlockHash) -> Result<Vec<Txid>, Error> {
        let path = format!("/block/{blockhash}/txids");

        self.get_response_json(&path).await
    }

    /// Get up to 25 [`Transaction`]s from a [`Block`], given its [`BlockHash`],
    /// beginning at `start_index` (starts from 0 if `start_index` is `None`).
    ///
    /// The `start_index` value MUST be a multiple of 25,
    /// else an error will be returned by Esplora.
    pub async fn get_block_txs(
        &self,
        blockhash: &BlockHash,
        start_index: Option<u32>,
    ) -> Result<Vec<Tx>, Error> {
        let path = match start_index {
            None => format!("/block/{blockhash}/txs"),
            Some(start_index) => format!("/block/{blockhash}/txs/{start_index}"),
        };

        self.get_response_json(&path).await
    }

    /// Gets some recent block summaries starting at the tip or at `height` if
    /// provided.
    ///
    /// The maximum number of summaries returned depends on the backend itself:
    /// esplora returns `10` while [mempool.space](https://mempool.space/docs/api) returns `15`.
    #[deprecated(since = "0.12.3", note = "use `get_block_infos` instead")]
    pub async fn get_blocks(&self, height: Option<u32>) -> Result<Vec<BlockSummary>, Error> {
        let path = match height {
            Some(height) => format!("/blocks/{height}"),
            None => "/blocks".to_string(),
        };
        let blocks: Vec<BlockSummary> = self.get_response_json(&path).await?;
        if blocks.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(blocks)
    }

    /// Get summaries about recent blocks as [`BlockInfo`]s,
    /// starting at the tip, or at `height`, if provided.
    ///
    /// The maximum number of elements returned depends on the backend itself:
    /// - Esplora returns `10`
    /// - [mempool.space](https://mempool.space/docs/api) returns `15`
    pub async fn get_block_infos(&self, height: Option<u32>) -> Result<Vec<BlockInfo>, Error> {
        let path = match height {
            Some(height) => format!("/blocks/{height}"),
            None => "/blocks".to_string(),
        };
        let blocks: Vec<BlockInfo> = self.get_response_json(&path).await?;
        if blocks.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(blocks)
    }

    /// Get all UTXOs locked to an address.
    pub async fn get_address_utxos(&self, address: &Address) -> Result<Vec<Utxo>, Error> {
        let path = format!("/address/{address}/utxo");

        self.get_response_json(&path).await
    }

    /// Get all [`Utxo`]s locked to a [`Script`].
    pub async fn get_scripthash_utxos(&self, script: &Script) -> Result<Vec<Utxo>, Error> {
        let script_hash = sha256::Hash::hash(script.as_bytes());
        let path = format!("/scripthash/{script_hash}/utxo");

        self.get_response_json(&path).await
    }

    /// Get the underlying base URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Get the underlying [`Client`].
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Sends a GET request to the given `url`, retrying failed attempts
    /// for retryable error codes until max retries hit.
    async fn get_with_retry(&self, url: &str) -> Result<Response, Error> {
        self.get_with_retry_policy(url, false).await
    }

    async fn get_with_retry_policy(&self, url: &str, fresh: bool) -> Result<Response, Error> {
        let mut delay = BASE_BACKOFF_MILLIS;
        let mut attempts = 0;

        loop {
            S::before_request(url).await;
            let request = self.client.get(url);
            // Fetch cache mode avoids adding a custom CORS request header in browsers.
            #[cfg(target_arch = "wasm32")]
            let request = if fresh {
                request.fetch_cache_no_store()
            } else {
                request
            };
            #[cfg(not(target_arch = "wasm32"))]
            let request = if fresh {
                request.header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
            } else {
                request
            };
            let response = request.send().await?;
            S::after_response(
                url,
                response.status().as_u16(),
                response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()),
            );
            match response {
                resp if attempts < self.max_retries && is_status_retryable(resp.status()) => {
                    S::sleep(delay).await;
                    attempts += 1;
                    delay *= 2;
                }
                resp => return Ok(resp),
            }
        }
    }
}

fn is_status_retryable(status: reqwest::StatusCode) -> bool {
    RETRYABLE_ERROR_CODES.contains(&status.as_u16())
}

/// Sleeper trait that allows any async runtime to be used.
pub trait Sleeper: 'static {
    /// The `Future` type returned by the sleep function.
    type Sleep: std::future::Future<Output = ()>;
    /// Create a `Future` that completes after the specified [`Duration`].
    fn sleep(dur: Duration) -> Self::Sleep;

    /// Optional application-owned admission policy, applied to each HTTP attempt.
    /// The default preserves upstream behavior. Dropping this future must cancel
    /// admission; the hook does not retry or change the request.
    fn before_request(
        _url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Observe overload headers before response parsing, including non-JSON errors.
    fn after_response(_url: &str, _status: u16, _retry_after: Option<&str>) {}
}

/// The default `Sleeper` implementation using the underlying async runtime.
#[derive(Debug, Clone, Copy)]
pub struct DefaultSleeper;

#[cfg(any(test, feature = "tokio"))]
impl Sleeper for DefaultSleeper {
    type Sleep = tokio::time::Sleep;

    fn sleep(dur: std::time::Duration) -> Self::Sleep {
        tokio::time::sleep(dur)
    }
}
